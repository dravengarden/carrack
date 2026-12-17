//! Bundle plaintext: a deterministic `ustar` archive that describes itself.
//!
//! The first entry is `MANIFEST.json`. Every following entry is one stored
//! segment, in manifest order. Any tar program can unpack a decrypted bundle.

use crate::valid_sha256;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use thiserror::Error;

/// Manifest schema identity.
pub const BUNDLE_SCHEMA: &str = "carrack-offsite-bundle/v1";
/// Name of the first tar entry.
pub const MANIFEST_NAME: &str = "MANIFEST.json";
/// Largest number of segments in one bundle.
pub const MAX_BUNDLE_SEGMENTS: usize = 200;

const BLOCK: usize = 512;
const MAX_MANIFEST_BYTES: usize = 1024 * 1024;

/// Why a bundle could not be built or read.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum BundleError {
    /// The manifest or an entry breaks the format.
    #[error("invalid bundle: {0}")]
    Invalid(&'static str),
    /// A segment does not match the manifest.
    #[error("segment {0} does not match its manifest entry")]
    Segment(String),
}

/// One segment listed in a bundle manifest.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestSegment {
    /// Primary key of the recorded segment in its stream.
    pub receipt_key: String,
    /// Segment file name, unique in its stream.
    pub segment_name: String,
    /// SHA-256 of the decoded segment file.
    pub uncompressed_sha256: String,
    /// Size of the decoded segment file.
    pub uncompressed_bytes: u64,
    /// SHA-256 of the stored bytes. Equal to the uncompressed one when the
    /// segment is stored without compression.
    pub stored_sha256: String,
    /// Size of the stored bytes.
    pub stored_bytes: u64,
    /// The operator confirmed that no copy of this segment exists any more.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub missing: bool,
}

impl ManifestSegment {
    /// Whether the stored bytes are Zstandard compressed.
    #[must_use]
    pub fn compressed(&self) -> bool {
        self.stored_sha256 != self.uncompressed_sha256
    }
}

/// Self-description stored as the first entry of every bundle.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BundleManifest {
    /// Always [`BUNDLE_SCHEMA`].
    pub schema: String,
    /// Recorder stream of every segment in the bundle.
    pub stream_id: String,
    /// Gapless bundle number in the stream, starting at 1.
    pub sequence: u64,
    /// Segments in storage order.
    pub segments: Vec<ManifestSegment>,
}

/// A stream ID is safe as a file and directory name.
#[must_use]
pub fn valid_stream_id(value: &str) -> bool {
    safe_name(value, 128)
}

/// A segment name is safe as a tar entry and as a local file name.
#[must_use]
pub fn valid_segment_name(value: &str) -> bool {
    safe_name(value, 100) && value != MANIFEST_NAME
}

fn safe_name(value: &str, limit: usize) -> bool {
    !value.is_empty()
        && value.len() <= limit
        && !value.starts_with('.')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

/// Google Drive name of one upload attempt.
#[must_use]
pub fn bundle_file_name(stream_id: &str, sequence: u64, attempt: u64) -> String {
    format!("{stream_id}-{sequence:08}-a{attempt}.tar.carrenc1")
}

impl BundleManifest {
    /// Creates a manifest for `segments`.
    #[must_use]
    pub fn new(stream_id: String, sequence: u64, segments: Vec<ManifestSegment>) -> Self {
        Self {
            schema: BUNDLE_SCHEMA.to_owned(),
            stream_id,
            sequence,
            segments,
        }
    }

    fn validate(&self) -> Result<(), BundleError> {
        if self.schema != BUNDLE_SCHEMA {
            return Err(BundleError::Invalid("unknown manifest schema"));
        }
        if !valid_stream_id(&self.stream_id) || self.sequence == 0 {
            return Err(BundleError::Invalid("bad stream or sequence"));
        }
        if self.segments.is_empty() || self.segments.len() > MAX_BUNDLE_SEGMENTS {
            return Err(BundleError::Invalid("bad number of segments"));
        }
        let mut names = std::collections::BTreeSet::new();
        let mut keys = std::collections::BTreeSet::new();
        for segment in &self.segments {
            if !valid_segment_name(&segment.segment_name)
                || segment.receipt_key.is_empty()
                || !valid_sha256(&segment.uncompressed_sha256)
                || !valid_sha256(&segment.stored_sha256)
                || segment.stored_bytes == 0
                || segment.uncompressed_bytes == 0
                || (!segment.compressed() && segment.stored_bytes != segment.uncompressed_bytes)
            {
                return Err(BundleError::Invalid("bad segment entry"));
            }
            if !names.insert(&segment.segment_name) || !keys.insert(&segment.receipt_key) {
                return Err(BundleError::Invalid("duplicate segment"));
            }
        }
        Ok(())
    }

    fn encode(&self) -> Result<Vec<u8>, BundleError> {
        self.validate()?;
        let bytes = serde_json::to_vec(self)
            .map_err(|_| BundleError::Invalid("manifest cannot be encoded"))?;
        if bytes.len() > MAX_MANIFEST_BYTES {
            return Err(BundleError::Invalid("manifest is too large"));
        }
        Ok(bytes)
    }
}

const fn padded(length: usize) -> usize {
    length.div_ceil(BLOCK) * BLOCK
}

fn octal(field: &mut [u8], value: u64) {
    let digits = field.len() - 1;
    let text = format!("{value:0digits$o}");
    field[..digits].copy_from_slice(text.as_bytes());
}

fn header(name: &str, size: usize) -> [u8; BLOCK] {
    let mut block = [0_u8; BLOCK];
    block[..name.len()].copy_from_slice(name.as_bytes());
    octal(&mut block[100..108], 0o644);
    octal(&mut block[108..116], 0);
    octal(&mut block[116..124], 0);
    octal(&mut block[124..136], size as u64);
    octal(&mut block[136..148], 0);
    block[148..156].fill(b' ');
    block[156] = b'0';
    block[257..263].copy_from_slice(b"ustar\0");
    block[263..265].copy_from_slice(b"00");
    let sum: u64 = block.iter().map(|byte| u64::from(*byte)).sum();
    octal(&mut block[148..155], sum);
    block[155] = b' ';
    block
}

/// Exact plaintext size of a bundle with this manifest.
///
/// # Errors
///
/// Returns [`BundleError`] if the manifest is invalid.
pub fn planned_bundle_bytes(manifest: &BundleManifest) -> Result<u64, BundleError> {
    let manifest_bytes = manifest.encode()?.len();
    let mut total = (BLOCK + padded(manifest_bytes) + 2 * BLOCK) as u64;
    for segment in manifest.segments.iter().filter(|segment| !segment.missing) {
        let stored = segment.stored_bytes.div_ceil(BLOCK as u64) * BLOCK as u64;
        total = total
            .checked_add(stored)
            .and_then(|total| total.checked_add(BLOCK as u64))
            .ok_or(BundleError::Invalid("bundle size overflow"))?;
    }
    Ok(total)
}

/// Builds a bundle in memory, one segment at a time.
pub struct BundleBuilder {
    manifest: BundleManifest,
    next: usize,
    buffer: Vec<u8>,
}

impl BundleBuilder {
    /// Starts a bundle and allocates its exact final size.
    ///
    /// # Errors
    ///
    /// Returns [`BundleError`] if the manifest is invalid.
    pub fn new(manifest: BundleManifest) -> Result<Self, BundleError> {
        let encoded = manifest.encode()?;
        let total = usize::try_from(planned_bundle_bytes(&manifest)?)
            .map_err(|_| BundleError::Invalid("bundle is too large"))?;
        let mut builder = Self {
            manifest,
            next: 0,
            buffer: Vec::with_capacity(total),
        };
        builder.append(MANIFEST_NAME, &encoded);
        builder.skip_missing();
        Ok(builder)
    }

    fn append(&mut self, name: &str, bytes: &[u8]) {
        self.buffer.extend_from_slice(&header(name, bytes.len()));
        self.buffer.extend_from_slice(bytes);
        self.buffer.resize(padded(self.buffer.len()), 0);
    }

    fn skip_missing(&mut self) {
        while self
            .manifest
            .segments
            .get(self.next)
            .is_some_and(|segment| segment.missing)
        {
            self.next += 1;
        }
    }

    /// Next segment whose stored bytes must be given to [`Self::push`].
    #[must_use]
    pub fn next_segment(&self) -> Option<&ManifestSegment> {
        self.manifest.segments.get(self.next)
    }

    /// Adds the stored bytes of [`Self::next_segment`]. `sha256` is the hash the
    /// caller computed over exactly these bytes.
    ///
    /// # Errors
    ///
    /// Returns [`BundleError`] if size or hash differ from the manifest.
    pub fn push(&mut self, bytes: &[u8], sha256: [u8; 32]) -> Result<(), BundleError> {
        let segment = self
            .next_segment()
            .ok_or(BundleError::Invalid("too many segments"))?;
        if segment.stored_bytes != bytes.len() as u64
            || segment.stored_sha256 != hex::encode(sha256)
        {
            return Err(BundleError::Segment(segment.segment_name.clone()));
        }
        let name = segment.segment_name.clone();
        self.append(&name, bytes);
        self.next += 1;
        self.skip_missing();
        Ok(())
    }

    /// Completes the archive.
    ///
    /// # Errors
    ///
    /// Returns [`BundleError`] if a segment is still outstanding.
    pub fn finish(mut self) -> Result<Vec<u8>, BundleError> {
        if self.next_segment().is_some() {
            return Err(BundleError::Invalid("a segment was not added"));
        }
        self.buffer.resize(self.buffer.len() + 2 * BLOCK, 0);
        Ok(self.buffer)
    }
}

/// Strict reader of a decrypted bundle.
pub struct BundleReader<'a> {
    manifest: BundleManifest,
    entries: Vec<(usize, &'a [u8])>,
}

impl<'a> BundleReader<'a> {
    /// Parses a bundle and checks every stored segment against the manifest.
    /// Only the exact bytes [`BundleBuilder`] produces are accepted.
    ///
    /// # Errors
    ///
    /// Returns [`BundleError`] if the format or any stored hash is wrong.
    pub fn parse(plaintext: &'a [u8]) -> Result<Self, BundleError> {
        let mut cursor = 0_usize;
        let encoded = Self::entry(plaintext, &mut cursor, MANIFEST_NAME, None)?;
        if encoded.len() > MAX_MANIFEST_BYTES {
            return Err(BundleError::Invalid("manifest is too large"));
        }
        let manifest: BundleManifest = serde_json::from_slice(encoded)
            .map_err(|_| BundleError::Invalid("manifest is not valid JSON"))?;
        if manifest.encode()? != encoded {
            return Err(BundleError::Invalid("manifest is not canonical"));
        }
        let mut entries = Vec::with_capacity(manifest.segments.len());
        for (index, segment) in manifest.segments.iter().enumerate() {
            if segment.missing {
                continue;
            }
            let bytes = Self::entry(
                plaintext,
                &mut cursor,
                &segment.segment_name,
                Some(segment.stored_bytes),
            )?;
            if hex::encode(Sha256::digest(bytes)) != segment.stored_sha256 {
                return Err(BundleError::Segment(segment.segment_name.clone()));
            }
            entries.push((index, bytes));
        }
        let rest = plaintext
            .get(cursor..)
            .ok_or(BundleError::Invalid("bundle is truncated"))?;
        if rest.len() != 2 * BLOCK || rest.iter().any(|byte| *byte != 0) {
            return Err(BundleError::Invalid("bad end of archive"));
        }
        Ok(Self { manifest, entries })
    }

    fn entry(
        plaintext: &'a [u8],
        cursor: &mut usize,
        name: &str,
        size: Option<u64>,
    ) -> Result<&'a [u8], BundleError> {
        const TRUNCATED: BundleError = BundleError::Invalid("bundle is truncated");
        let start = cursor.checked_add(BLOCK).ok_or(TRUNCATED)?;
        let block = plaintext.get(*cursor..start).ok_or(TRUNCATED)?;
        let digits = std::str::from_utf8(&block[124..135])
            .ok()
            .filter(|text| text.bytes().all(|byte| byte.is_ascii_digit()))
            .ok_or(BundleError::Invalid("bad entry header"))?;
        let length = usize::from_str_radix(digits, 8)
            .map_err(|_| BundleError::Invalid("bad entry header"))?;
        if block != header(name, length) || size.is_some_and(|size| size != length as u64) {
            return Err(BundleError::Invalid("unexpected entry"));
        }
        let end = start.checked_add(length).ok_or(TRUNCATED)?;
        let next = start.checked_add(padded(length)).ok_or(TRUNCATED)?;
        let bytes = plaintext.get(start..end).ok_or(TRUNCATED)?;
        let padding = plaintext.get(end..next).ok_or(TRUNCATED)?;
        if padding.iter().any(|byte| *byte != 0) {
            return Err(BundleError::Invalid("bad entry padding"));
        }
        *cursor = next;
        Ok(bytes)
    }

    /// The verified manifest.
    #[must_use]
    pub const fn manifest(&self) -> &BundleManifest {
        &self.manifest
    }

    /// Every stored segment with its verified bytes.
    pub fn segments(&self) -> impl Iterator<Item = (&ManifestSegment, &'a [u8])> {
        self.entries
            .iter()
            .map(|(index, bytes)| (&self.manifest.segments[*index], *bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn segment(name: &str, stored: &[u8]) -> ManifestSegment {
        ManifestSegment {
            receipt_key: format!("prefix/{name}.upload.json"),
            segment_name: name.to_owned(),
            uncompressed_sha256: "1".repeat(64),
            uncompressed_bytes: 5_000,
            stored_sha256: hex::encode(Sha256::digest(stored)),
            stored_bytes: stored.len() as u64,
            missing: false,
        }
    }

    fn build(manifest: BundleManifest, bodies: &[&[u8]]) -> Vec<u8> {
        let planned = planned_bundle_bytes(&manifest).expect("plan");
        let mut builder = BundleBuilder::new(manifest).expect("start");
        for body in bodies {
            builder
                .push(body, Sha256::digest(body).into())
                .expect("push");
        }
        let bytes = builder.finish().expect("finish");
        assert_eq!(bytes.len() as u64, planned);
        bytes
    }

    fn sample() -> (BundleManifest, Vec<u8>) {
        let (one, two) = (vec![7_u8; 512], vec![9_u8; 1300]);
        let manifest = BundleManifest::new(
            "stream-1".to_owned(),
            3,
            vec![segment("a.sealed", &one), segment("b.sealed", &two)],
        );
        (manifest.clone(), build(manifest, &[&one, &two]))
    }

    #[test]
    fn bundle_is_deterministic_and_round_trips() {
        let (manifest, bytes) = sample();
        assert_eq!(bytes, sample().1);
        assert_eq!(
            hex::encode(Sha256::digest(&bytes)),
            "185c071a8e2dd792122a7f75e7558c000af49a157743fc121251ba23aa52ef21",
            "the stored format must never change"
        );
        let reader = BundleReader::parse(&bytes).expect("parse");
        assert_eq!(reader.manifest(), &manifest);
        let sizes: Vec<_> = reader.segments().map(|(_, bytes)| bytes.len()).collect();
        assert_eq!(sizes, [512, 1300]);
    }

    #[test]
    fn every_changed_byte_is_detected() {
        let (manifest, bytes) = sample();
        for index in 0..bytes.len() {
            let mut changed = bytes.clone();
            changed[index] ^= 1;
            // A changed manifest field may still parse. Encryption protects
            // the whole bundle; here it must at least never pass unnoticed.
            let unnoticed =
                BundleReader::parse(&changed).is_ok_and(|reader| *reader.manifest() == manifest);
            assert!(!unnoticed, "byte {index}");
        }
        for length in [0, 100, 512, bytes.len() - 1] {
            assert!(BundleReader::parse(&bytes[..length]).is_err());
        }
    }

    #[test]
    fn system_tar_can_list_the_bundle() {
        use std::io::Write as _;
        let (_, bytes) = sample();
        let Ok(mut child) = std::process::Command::new("tar")
            .args(["-tf", "-"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
        else {
            return;
        };
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(&bytes)
            .expect("write");
        let output = child.wait_with_output().expect("tar");
        assert!(output.status.success());
        assert_eq!(output.stdout, b"MANIFEST.json\na.sealed\nb.sealed\n");
    }

    #[test]
    fn missing_segments_are_listed_without_bytes() {
        let body = vec![1_u8; 10];
        let mut lost = segment("lost.sealed", &body);
        lost.missing = true;
        let manifest = BundleManifest::new(
            "s".to_owned(),
            1,
            vec![
                lost.clone(),
                segment("kept.sealed", &body),
                lost_named(&lost),
            ],
        );
        let bytes = build(manifest, &[&body]);
        let reader = BundleReader::parse(&bytes).expect("parse");
        assert_eq!(reader.segments().count(), 1);
        assert!(reader.manifest().segments[0].missing);
    }

    fn lost_named(lost: &ManifestSegment) -> ManifestSegment {
        ManifestSegment {
            receipt_key: "other".to_owned(),
            segment_name: "lost-2.sealed".to_owned(),
            ..lost.clone()
        }
    }

    #[test]
    fn builder_rejects_wrong_bytes_and_unsafe_names() {
        let body = vec![1_u8; 10];
        let manifest =
            |name: &str| BundleManifest::new("s".to_owned(), 1, vec![segment(name, &body)]);
        let mut builder = BundleBuilder::new(manifest("a")).expect("start");
        assert!(builder.push(&body, [0; 32]).is_err());
        assert!(
            builder
                .push(&body[1..], Sha256::digest(&body[1..]).into())
                .is_err()
        );
        assert!(builder.finish().is_err());
        for name in [
            "",
            "../a",
            "a/b",
            ".hidden",
            "MANIFEST.json",
            &"x".repeat(101),
        ] {
            assert!(BundleBuilder::new(manifest(name)).is_err(), "{name}");
        }
    }
}
