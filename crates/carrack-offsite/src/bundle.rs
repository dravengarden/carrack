//! Bundle plaintext: a deterministic `ustar` archive that describes itself.
//!
//! The first entry is `MANIFEST.json`. Every following entry holds the stored
//! bytes of one object and is named by its position in the manifest, so any tar
//! program can unpack a decrypted bundle.
//!
//! The writer is strict: the same manifest always gives the same bytes. The
//! reader ignores unknown manifest fields and does not enforce writer limits.

use crate::valid_sha256;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use thiserror::Error;

/// Manifest schema identity. A change of meaning needs a new one.
pub const BUNDLE_SCHEMA: &str = "carrack-bundle/v1";
/// Name of the first tar entry.
pub const MANIFEST_NAME: &str = "MANIFEST.json";
/// Largest number of objects the writer puts in one bundle.
pub const MAX_BUNDLE_OBJECTS: usize = 200;
/// Encoding of an object stored unchanged.
pub const IDENTITY: &str = "identity";
/// Encoding of an object stored as one Zstandard frame.
pub const ZSTD: &str = "zstd";

const BLOCK: usize = 512;
const MAX_WRITTEN_MANIFEST_BYTES: usize = 1024 * 1024;
const MAX_READ_MANIFEST_BYTES: usize = 64 * 1024 * 1024;

/// Why a bundle could not be built or read.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum BundleError {
    /// The manifest or an entry breaks the format.
    #[error("invalid bundle: {0}")]
    Invalid(&'static str),
    /// The stored bytes of an object do not match the manifest.
    #[error("object {0} does not match its manifest entry")]
    Object(String),
}

/// A range of the encoded file. Reserved for files larger than one bundle.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Slice {
    /// First byte in the encoded file.
    pub offset: u64,
    /// Length of this range.
    pub bytes: u64,
    /// SHA-256 of this range.
    pub sha256: String,
}

/// One object listed in a bundle manifest.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ManifestObject {
    /// Relative path with `/` separators.
    pub name: String,
    /// SHA-256 of the original file.
    pub sha256: String,
    /// Size of the original file.
    pub bytes: u64,
    /// Name of the codec that made the stored bytes.
    pub encoding: String,
    /// SHA-256 of the whole encoded file.
    pub stored_sha256: String,
    /// Size of the whole encoded file.
    pub stored_bytes: u64,
    /// When Carrack recorded the object, in Unix milliseconds.
    pub discovered_at_ms: u64,
    /// Time given by the source, in Unix milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_at_ms: Option<u64>,
    /// Informational media type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    /// The operator confirmed that no copy of this object exists any more.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub missing: bool,
    /// Set if the entry holds only a part of the encoded file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slice: Option<Slice>,
}

impl ManifestObject {
    /// Size and SHA-256 of the bytes in the archive.
    #[must_use]
    pub fn payload(&self) -> (u64, &str) {
        self.slice
            .as_ref()
            .map_or((self.stored_bytes, &self.stored_sha256), |slice| {
                (slice.bytes, &slice.sha256)
            })
    }

    fn valid(&self) -> bool {
        valid_object_name(&self.name)
            && valid_encoding(&self.encoding)
            && valid_sha256(&self.sha256)
            && valid_sha256(&self.stored_sha256)
            && (self.encoding != IDENTITY
                || (self.stored_bytes == self.bytes && self.stored_sha256 == self.sha256))
            && self.slice.as_ref().is_none_or(|slice| {
                slice.bytes > 0
                    && valid_sha256(&slice.sha256)
                    && slice
                        .offset
                        .checked_add(slice.bytes)
                        .is_some_and(|end| end <= self.stored_bytes)
            })
    }
}

/// Self-description stored as the first entry of every bundle.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BundleManifest {
    /// Always [`BUNDLE_SCHEMA`].
    pub schema: String,
    /// Random identity of the offsite database that numbered this bundle.
    pub archive_id: String,
    /// Owner of every object in the bundle.
    pub dataset_id: String,
    /// Stream of every object, if the dataset has streams.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream_id: Option<String>,
    /// Gapless bundle number in the dataset and stream, starting at 1.
    pub sequence: u64,
    /// Retired bundle whose objects this one took over.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaces: Option<u64>,
    /// Objects in storage order.
    pub objects: Vec<ManifestObject>,
}

/// A dataset or stream ID is safe as a file and directory name.
#[must_use]
pub fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && !value.starts_with('.')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

/// An object name is a relative path that cannot leave its folder.
#[must_use]
pub fn valid_object_name(value: &str) -> bool {
    value.len() <= 1024
        && !value.contains(['\\'])
        && !value.chars().any(char::is_control)
        && value
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

/// A codec name such as `zstd` or `acme-tick/v1`.
#[must_use]
pub fn valid_encoding(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(byte, b'.' | b'_' | b'-' | b'/')
        })
}

/// Name of one upload attempt in a sink. Restore does not depend on it.
#[must_use]
pub fn bundle_file_name(
    dataset_id: &str,
    stream_id: Option<&str>,
    sequence: u64,
    attempt: u64,
) -> String {
    let owner = stream_id.unwrap_or(dataset_id);
    format!("{owner}-{sequence:08}-a{attempt}.tar.carrenc1")
}

fn entry_name(index: usize) -> String {
    format!("{:06}", index + 1)
}

impl BundleManifest {
    fn validate(&self) -> Result<(), BundleError> {
        if self.schema != BUNDLE_SCHEMA {
            return Err(BundleError::Invalid("unknown manifest schema"));
        }
        if self.archive_id.len() != 32
            || !self
                .archive_id
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            || !valid_id(&self.dataset_id)
            || self.stream_id.as_deref().is_some_and(|id| !valid_id(id))
        {
            return Err(BundleError::Invalid("bad archive, dataset or stream"));
        }
        if self.sequence == 0
            || self
                .replaces
                .is_some_and(|replaced| replaced == 0 || replaced >= self.sequence)
        {
            return Err(BundleError::Invalid("bad bundle number"));
        }
        if self.objects.is_empty() {
            return Err(BundleError::Invalid("no objects"));
        }
        let mut identities = std::collections::BTreeSet::new();
        for object in &self.objects {
            if !object.valid() {
                return Err(BundleError::Invalid("bad object entry"));
            }
            let offset = object.slice.as_ref().map(|slice| slice.offset);
            if !identities.insert((&object.name, &object.sha256, offset)) {
                return Err(BundleError::Invalid("duplicate object"));
            }
        }
        Ok(())
    }

    /// The exact manifest bytes the writer stores.
    ///
    /// # Errors
    ///
    /// Returns [`BundleError`] if the manifest is invalid or over a writer limit.
    pub fn encode(&self) -> Result<Vec<u8>, BundleError> {
        self.validate()?;
        if self.objects.len() > MAX_BUNDLE_OBJECTS {
            return Err(BundleError::Invalid("too many objects"));
        }
        let bytes = serde_json::to_vec(self)
            .map_err(|_| BundleError::Invalid("manifest cannot be encoded"))?;
        if bytes.len() > MAX_WRITTEN_MANIFEST_BYTES {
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
    for object in manifest.objects.iter().filter(|object| !object.missing) {
        let stored = object.payload().0.div_ceil(BLOCK as u64) * BLOCK as u64;
        total = total
            .checked_add(stored)
            .and_then(|total| total.checked_add(BLOCK as u64))
            .ok_or(BundleError::Invalid("bundle size overflow"))?;
    }
    Ok(total)
}

/// Builds a bundle in memory, one object at a time.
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
            .objects
            .get(self.next)
            .is_some_and(|object| object.missing)
        {
            self.next += 1;
        }
    }

    /// Next object whose stored bytes must be given to [`Self::push`].
    #[must_use]
    pub fn next_object(&self) -> Option<&ManifestObject> {
        self.manifest.objects.get(self.next)
    }

    /// Adds the stored bytes of [`Self::next_object`]. `sha256` is the hash the
    /// caller computed over exactly these bytes.
    ///
    /// # Errors
    ///
    /// Returns [`BundleError`] if size or hash differ from the manifest.
    pub fn push(&mut self, bytes: &[u8], sha256: [u8; 32]) -> Result<(), BundleError> {
        let object = self
            .next_object()
            .ok_or(BundleError::Invalid("too many objects"))?;
        if object.payload() != (bytes.len() as u64, hex::encode(sha256).as_str()) {
            return Err(BundleError::Object(object.name.clone()));
        }
        self.append(&entry_name(self.next), bytes);
        self.next += 1;
        self.skip_missing();
        Ok(())
    }

    /// Completes the archive.
    ///
    /// # Errors
    ///
    /// Returns [`BundleError`] if an object is still outstanding.
    pub fn finish(mut self) -> Result<Vec<u8>, BundleError> {
        if self.next_object().is_some() {
            return Err(BundleError::Invalid("an object was not added"));
        }
        self.buffer.resize(self.buffer.len() + 2 * BLOCK, 0);
        Ok(self.buffer)
    }
}

/// Reader of a decrypted bundle.
pub struct BundleReader<'a> {
    manifest: BundleManifest,
    entries: Vec<(usize, &'a [u8])>,
}

impl<'a> BundleReader<'a> {
    /// Parses a bundle and checks every stored object against the manifest.
    ///
    /// # Errors
    ///
    /// Returns [`BundleError`] if the format or any stored hash is wrong.
    pub fn parse(plaintext: &'a [u8]) -> Result<Self, BundleError> {
        let mut cursor = 0_usize;
        let encoded = Self::entry(plaintext, &mut cursor, MANIFEST_NAME, None)?;
        if encoded.len() > MAX_READ_MANIFEST_BYTES {
            return Err(BundleError::Invalid("manifest is too large"));
        }
        let manifest: BundleManifest = serde_json::from_slice(encoded)
            .map_err(|_| BundleError::Invalid("manifest is not valid JSON"))?;
        manifest.validate()?;
        let mut entries = Vec::with_capacity(manifest.objects.len());
        for (index, object) in manifest.objects.iter().enumerate() {
            if object.missing {
                continue;
            }
            let (size, sha256) = object.payload();
            let bytes = Self::entry(plaintext, &mut cursor, &entry_name(index), Some(size))?;
            if hex::encode(Sha256::digest(bytes)) != sha256 {
                return Err(BundleError::Object(object.name.clone()));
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

    /// Every stored object with its verified bytes.
    pub fn objects(&self) -> impl Iterator<Item = (&ManifestObject, &'a [u8])> {
        self.entries
            .iter()
            .map(|(index, bytes)| (&self.manifest.objects[*index], *bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn object(name: &str, stored: &[u8]) -> ManifestObject {
        ManifestObject {
            name: name.to_owned(),
            sha256: "1".repeat(64),
            bytes: 5_000,
            encoding: ZSTD.to_owned(),
            stored_sha256: hex::encode(Sha256::digest(stored)),
            stored_bytes: stored.len() as u64,
            discovered_at_ms: 1_797_000_000_000,
            source_at_ms: None,
            media_type: None,
            missing: false,
            slice: None,
        }
    }

    fn manifest(objects: Vec<ManifestObject>) -> BundleManifest {
        BundleManifest {
            schema: BUNDLE_SCHEMA.to_owned(),
            archive_id: "0123456789abcdef0123456789abcdef".to_owned(),
            dataset_id: "dataset-1".to_owned(),
            stream_id: Some("stream-1".to_owned()),
            sequence: 3,
            replaces: None,
            objects,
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

    /// Uses every field of the format.
    fn sample() -> (BundleManifest, Vec<u8>) {
        let (one, two) = (vec![7_u8; 512], vec![9_u8; 1300]);
        let empty = ManifestObject {
            sha256: hex::encode(Sha256::digest(b"")),
            bytes: 0,
            encoding: IDENTITY.to_owned(),
            media_type: Some("application/json".to_owned()),
            source_at_ms: Some(1_796_999_999_999),
            ..object("empty.json", b"")
        };
        let lost = ManifestObject {
            missing: true,
            ..object("lost", &one)
        };
        let part = ManifestObject {
            stored_sha256: "2".repeat(64),
            stored_bytes: 9_000,
            encoding: "acme-tick/v1".to_owned(),
            slice: Some(Slice {
                offset: 1_300,
                bytes: 1_300,
                sha256: hex::encode(Sha256::digest(&two)),
            }),
            ..object("part", b"")
        };
        let manifest = BundleManifest {
            replaces: Some(2),
            ..manifest(vec![
                object("2026/12/17/\u{65e5}\u{672c} a.json", &one),
                lost,
                empty,
                part,
            ])
        };
        (manifest.clone(), build(manifest, &[&one, b"", &two]))
    }

    #[test]
    fn bundle_is_deterministic_and_round_trips() {
        let (manifest, bytes) = sample();
        assert_eq!(bytes, sample().1);
        assert_eq!(
            hex::encode(Sha256::digest(&bytes)),
            "98682df30f1d43c76169dead514b9e364078a122c97e7b95faac9d0931984945",
            "the stored format must never change"
        );
        let reader = BundleReader::parse(&bytes).expect("parse");
        assert_eq!(reader.manifest(), &manifest);
        let sizes: Vec<_> = reader.objects().map(|(_, bytes)| bytes.len()).collect();
        assert_eq!(sizes, [512, 0, 1300]);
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
        // The missing second object keeps its number.
        assert_eq!(output.stdout, b"MANIFEST.json\n000001\n000003\n000004\n");
    }

    #[test]
    fn readers_accept_later_fields_and_larger_bundles() {
        let body = [1_u8; 10];
        let objects: Vec<_> = (0..=MAX_BUNDLE_OBJECTS)
            .map(|index| object(&format!("o{index}"), &body))
            .collect();
        let large = manifest(objects);
        assert!(large.encode().is_err(), "the writer has a limit");
        let mut value = serde_json::to_value(&large).expect("json");
        value["added_later"] = serde_json::json!({"x": 1});
        value["objects"][0]["added_later"] = serde_json::json!(true);
        let encoded = serde_json::to_vec(&value).expect("json");
        let mut archive = Vec::new();
        let names = (0..=MAX_BUNDLE_OBJECTS).map(entry_name);
        for (name, bytes) in std::iter::once((MANIFEST_NAME.to_owned(), encoded.as_slice()))
            .chain(names.map(|name| (name, body.as_slice())))
        {
            archive.extend_from_slice(&header(&name, bytes.len()));
            archive.extend_from_slice(bytes);
            archive.resize(padded(archive.len()), 0);
        }
        archive.resize(archive.len() + 2 * BLOCK, 0);
        let reader = BundleReader::parse(&archive).expect("parse");
        assert_eq!(reader.objects().count(), MAX_BUNDLE_OBJECTS + 1);
        value["schema"] = serde_json::json!("carrack-bundle/v2");
        let later: BundleManifest = serde_json::from_value(value).expect("json");
        assert!(
            later.validate().is_err(),
            "another schema has another meaning"
        );
    }

    #[test]
    fn versions_of_one_name_fit_in_one_bundle() {
        let body = [1_u8; 10];
        let second = ManifestObject {
            sha256: "3".repeat(64),
            ..object("same", &body)
        };
        let bytes = build(
            manifest(vec![object("same", &body), second]),
            &[&body, &body],
        );
        assert_eq!(
            BundleReader::parse(&bytes)
                .expect("parse")
                .objects()
                .count(),
            2
        );
        let twice = manifest(vec![object("same", &body), object("same", &body)]);
        assert!(twice.encode().is_err());
    }

    #[test]
    fn builder_rejects_wrong_bytes_and_unsafe_names() {
        let body = [1_u8; 10];
        let mut builder = BundleBuilder::new(manifest(vec![object("a", &body)])).expect("start");
        assert!(builder.push(&body, [0; 32]).is_err());
        assert!(
            builder
                .push(&body[1..], Sha256::digest(&body[1..]).into())
                .is_err()
        );
        assert!(builder.finish().is_err());
        for name in [
            "",
            "/a",
            "a/",
            "a//b",
            "../a",
            "a/../b",
            "./a",
            "a\\b",
            "a\nb",
            &"x".repeat(1025),
        ] {
            assert!(
                manifest(vec![object(name, &body)]).encode().is_err(),
                "{name}"
            );
        }
        for name in [".hidden", "MANIFEST.json", "a b", &"xy".repeat(500)] {
            assert!(
                manifest(vec![object(name, &body)]).encode().is_ok(),
                "{name}"
            );
        }
        for encoding in ["", "ZSTD", "a b"] {
            let object = ManifestObject {
                encoding: encoding.to_owned(),
                ..object("a", &body)
            };
            assert!(manifest(vec![object]).encode().is_err(), "{encoding}");
        }
        let unchanged = ManifestObject {
            encoding: IDENTITY.to_owned(),
            ..object("a", &body)
        };
        assert!(manifest(vec![unchanged]).encode().is_err());
    }
}
