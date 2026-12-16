//! Source-neutral append-only recording, rotation, verification, and recovery.

use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use crc32c::{crc32c, crc32c_append};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

const MAGIC: &[u8; 8] = b"CRRKWS01";
const VERSION: u16 = 1;
const FIXED_RECORD_BYTES: usize = 1 + 8 + 8 + 16 + 4;
const CHECKSUM_BYTES: usize = 4;
const MAX_HEADER_BYTES: usize = 1024 * 1024;

/// Maximum accepted WebSocket application payload.
pub const MAX_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;

/// Connector-owned schema identities used by source-neutral segment mechanics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SegmentContract {
    /// Exact schema stored in every segment header.
    pub segment_schema: &'static str,
    /// Exact schema stored in every durable segment receipt.
    pub receipt_schema: &'static str,
}

impl SegmentContract {
    /// Declares one compiled segment compatibility contract.
    #[must_use]
    pub const fn new(segment_schema: &'static str, receipt_schema: &'static str) -> Self {
        Self {
            segment_schema,
            receipt_schema,
        }
    }

    fn validate(self) -> Result<(), SegmentError> {
        if valid_schema_identity(self.segment_schema) && valid_schema_identity(self.receipt_schema)
        {
            Ok(())
        } else {
            Err(SegmentError::InvalidContract)
        }
    }
}

/// Record kind stored in a raw segment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum RecordKind {
    /// Exact WebSocket text-message payload bytes.
    Text = 1,
    /// Exact WebSocket binary-message payload bytes.
    Binary = 2,
    /// Recorder-generated connection or lifecycle evidence.
    Control = 3,
    /// WebSocket ping payload.
    Ping = 4,
    /// WebSocket pong payload.
    Pong = 5,
    /// WebSocket close payload or close description.
    Close = 6,
}

impl TryFrom<u8> for RecordKind {
    type Error = SegmentError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Text),
            2 => Ok(Self::Binary),
            3 => Ok(Self::Control),
            4 => Ok(Self::Ping),
            5 => Ok(Self::Pong),
            6 => Ok(Self::Close),
            other => Err(SegmentError::UnknownRecordKind(other)),
        }
    }
}

/// Immutable segment header.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SegmentHeader {
    /// Format identity.
    pub schema: String,
    /// Recorder build identity supplied by the deployment.
    pub recorder_identity: String,
    /// Zero-based shard index.
    pub shard_index: u32,
    /// Total shard count.
    pub shard_count: u32,
    /// Exact digest of the connector-owned source selection.
    ///
    /// Serialized as `catalog_digest` to preserve the deployed v1 wire format.
    #[serde(rename = "catalog_digest")]
    pub selection_digest: String,
    /// Connector-selected members assigned to this shard.
    ///
    /// Serialized as `markets` to preserve the deployed v1 wire format.
    #[serde(rename = "markets")]
    pub members: Vec<String>,
    /// Segment creation wall-clock time in Unix nanoseconds.
    pub opened_at_ns: u64,
}

/// Evidence emitted beside every sealed segment.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SegmentReceipt {
    /// Receipt schema identity.
    pub schema: String,
    /// Sealed segment file name.
    pub segment: String,
    /// SHA-256 of the exact sealed segment bytes.
    pub sha256: String,
    /// Total segment bytes.
    pub bytes: u64,
    /// Number of complete records.
    pub records: u64,
    /// Sum of application and control payload bytes.
    pub payload_bytes: u64,
    /// Segment start time.
    pub opened_at_ns: u64,
    /// Segment seal time.
    pub sealed_at_ns: u64,
    /// Crash-recovery provenance, absent for an ordinary seal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery: Option<SegmentRecoveryMetadata>,
}

/// Provenance attached when startup recovery creates or repairs a receipt.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SegmentRecoveryMetadata {
    /// Recovery operation applied to the immutable segment.
    pub kind: String,
    /// Bytes discarded from an incomplete final record.
    pub truncated_bytes: u64,
    /// Wall-clock time at which recovery completed.
    pub recovered_at_ns: u64,
}

/// One bounded startup recovery outcome.
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum SegmentRecoveryOutcome {
    /// A crash-left current segment was sealed after validating complete records.
    CurrentSealed {
        /// Reconstructed durable receipt.
        receipt: SegmentReceipt,
        /// Incomplete tail bytes removed before sealing.
        truncated_bytes: u64,
    },
    /// A sealed segment's missing receipt was reconstructed.
    ReceiptRestored {
        /// Reconstructed durable receipt.
        receipt: SegmentReceipt,
    },
    /// A current segment containing no complete records was removed.
    EmptyCurrentDiscarded {
        /// Removed current segment file name.
        segment: String,
        /// Bytes in the incomplete tail that was discarded.
        truncated_bytes: u64,
    },
    /// A malformed segment was retained under a quarantine name.
    Quarantined {
        /// Original segment file name.
        segment: String,
        /// New retained quarantine file name.
        quarantine: String,
        /// Validation failure that prevented recovery.
        reason: String,
    },
}

/// One decoded record used only for format verification and processors.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RawRecord {
    /// Record kind.
    pub kind: RecordKind,
    /// Wall-clock receive time.
    pub wall_time_ns: u64,
    /// Nanoseconds since recorder start.
    pub monotonic_ns: u64,
    /// Connection identity.
    pub connection_id: Uuid,
    /// Exact stored payload.
    pub payload: Vec<u8>,
}

/// Append-only raw segment writer.
pub struct SegmentWriter {
    output_directory: PathBuf,
    current_path: PathBuf,
    file: File,
    hasher: Sha256,
    header: SegmentHeader,
    receipt_schema: &'static str,
    opened: Instant,
    last_sync: Instant,
    records: u64,
    payload_bytes: u64,
    bytes: u64,
    maximum_bytes: u64,
    maximum_age: Duration,
}

impl SegmentWriter {
    /// Opens a new exclusive `.current` segment.
    ///
    /// # Errors
    ///
    /// Returns an error when the directory or segment cannot be created or the
    /// header cannot be encoded.
    pub fn open(
        output_directory: impl AsRef<Path>,
        contract: SegmentContract,
        header: SegmentHeader,
        maximum_bytes: u64,
        maximum_age: Duration,
    ) -> Result<Self, SegmentError> {
        contract.validate()?;
        if header.schema != contract.segment_schema
            || header.shard_count == 0
            || header.shard_index >= header.shard_count
        {
            return Err(SegmentError::HeaderContractMismatch);
        }
        let output_directory = output_directory.as_ref().to_path_buf();
        fs::create_dir_all(&output_directory)?;
        let current_path = output_directory.join(format!(
            "shard-{}-{}.current",
            header.shard_index, header.opened_at_ns
        ));
        let file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&current_path)?;
        let mut writer = Self {
            output_directory,
            current_path,
            file,
            hasher: Sha256::new(),
            header,
            receipt_schema: contract.receipt_schema,
            opened: Instant::now(),
            last_sync: Instant::now(),
            records: 0,
            payload_bytes: 0,
            bytes: 0,
            maximum_bytes,
            maximum_age,
        };
        writer.write_header()?;
        Ok(writer)
    }

    fn write_header(&mut self) -> Result<(), SegmentError> {
        let header = serde_json::to_vec(&self.header)?;
        let length = u32::try_from(header.len()).map_err(|_| SegmentError::HeaderTooLarge)?;
        self.write_exact(MAGIC)?;
        self.write_exact(&VERSION.to_le_bytes())?;
        self.write_exact(&length.to_le_bytes())?;
        self.write_exact(&header)?;
        Ok(())
    }

    fn write_exact(&mut self, bytes: &[u8]) -> Result<(), SegmentError> {
        self.file.write_all(bytes)?;
        self.hasher.update(bytes);
        self.bytes = self
            .bytes
            .checked_add(u64::try_from(bytes.len()).expect("usize fits u64"))
            .ok_or(SegmentError::CounterOverflow)?;
        Ok(())
    }

    /// Appends one exact payload with its receive metadata and checksum.
    ///
    /// # Errors
    ///
    /// Returns an error for oversized payloads, counter overflow, or failed
    /// filesystem writes and synchronization.
    pub fn append(&mut self, record: &RawRecord) -> Result<(), SegmentError> {
        if record.payload.len() > MAX_PAYLOAD_BYTES {
            return Err(SegmentError::PayloadTooLarge(record.payload.len()));
        }
        let payload_length = u32::try_from(record.payload.len())
            .map_err(|_| SegmentError::PayloadTooLarge(record.payload.len()))?;
        let mut fixed = [0_u8; FIXED_RECORD_BYTES];
        fixed[0] = record.kind as u8;
        fixed[1..9].copy_from_slice(&record.wall_time_ns.to_le_bytes());
        fixed[9..17].copy_from_slice(&record.monotonic_ns.to_le_bytes());
        fixed[17..33].copy_from_slice(record.connection_id.as_bytes());
        fixed[33..37].copy_from_slice(&payload_length.to_le_bytes());
        let checksum = crc32c_append(crc32c(&fixed), &record.payload);
        self.write_exact(&fixed)?;
        self.write_exact(&record.payload)?;
        self.write_exact(&checksum.to_le_bytes())?;
        self.records = self
            .records
            .checked_add(1)
            .ok_or(SegmentError::CounterOverflow)?;
        self.payload_bytes = self
            .payload_bytes
            .checked_add(u64::from(payload_length))
            .ok_or(SegmentError::CounterOverflow)?;
        if self.last_sync.elapsed() >= Duration::from_secs(1) {
            self.file.sync_data()?;
            self.last_sync = Instant::now();
        }
        Ok(())
    }

    /// Whether size or age requires sealing this segment.
    #[must_use]
    pub fn should_seal(&self) -> bool {
        self.bytes >= self.maximum_bytes || self.opened.elapsed() >= self.maximum_age
    }

    /// Current segment byte count.
    #[must_use]
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Current segment record count.
    #[must_use]
    pub fn records(&self) -> u64 {
        self.records
    }

    /// Synchronizes every segment byte written so far to its backing storage.
    ///
    /// A long-running recorder uses this before publishing health evidence so
    /// the evidence never claims application records that exist only in the
    /// process or kernel write cache.
    ///
    /// # Errors
    ///
    /// Returns an error when the current segment cannot be synchronized.
    pub fn sync_data(&mut self) -> Result<(), SegmentError> {
        self.file.sync_data()?;
        self.last_sync = Instant::now();
        Ok(())
    }

    /// Flushes, syncs, atomically seals the segment, and writes a receipt.
    ///
    /// # Errors
    ///
    /// Returns an error when synchronization, rename, hashing metadata, or
    /// receipt persistence fails.
    pub fn seal(mut self) -> Result<SegmentReceipt, SegmentError> {
        self.file.flush()?;
        self.file.sync_all()?;
        let sealed_at_ns = unix_time_ns()?;
        let sha256 = hex::encode(self.hasher.finalize());
        let sealed_name = self
            .current_path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or(SegmentError::InvalidPath)?
            .replace(".current", ".sealed");
        let sealed_path = self.output_directory.join(&sealed_name);
        fs::rename(&self.current_path, &sealed_path)?;
        sync_directory(&self.output_directory)?;
        let receipt = SegmentReceipt {
            schema: self.receipt_schema.to_owned(),
            segment: sealed_name,
            sha256,
            bytes: self.bytes,
            records: self.records,
            payload_bytes: self.payload_bytes,
            opened_at_ns: self.header.opened_at_ns,
            sealed_at_ns,
            recovery: None,
        };
        persist_receipt(&sealed_path, &receipt)?;
        Ok(receipt)
    }

    /// Removes a newly opened replacement that contains no records.
    ///
    /// This is used only after a graceful shutdown sealed the previous writer.
    ///
    /// # Errors
    ///
    /// Returns an error if the writer contains records or cannot be removed.
    pub fn discard_empty(&mut self) -> Result<(), SegmentError> {
        if self.records != 0 {
            return Err(SegmentError::DiscardNonEmpty);
        }
        let directory = self.output_directory.clone();
        let path = self.current_path.clone();
        fs::remove_file(path)?;
        sync_directory(&directory)
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum TailPolicy {
    Reject,
    Recover,
}

struct SegmentScan {
    header: SegmentHeader,
    records: u64,
    payload_bytes: u64,
    complete_bytes: u64,
    original_bytes: u64,
    truncated_context: Option<&'static str>,
}

fn finish_scan(
    header: SegmentHeader,
    records: u64,
    payload_bytes: u64,
    complete_bytes: u64,
    original_bytes: u64,
    truncated_context: Option<&'static str>,
) -> SegmentScan {
    SegmentScan {
        header,
        records,
        payload_bytes,
        complete_bytes,
        original_bytes,
        truncated_context,
    }
}

fn read_record_part(
    file: &mut File,
    bytes: &mut [u8],
    context: &'static str,
    tail_policy: TailPolicy,
) -> Result<bool, SegmentError> {
    match file.read_exact(bytes) {
        Ok(()) => Ok(true),
        Err(error)
            if error.kind() == std::io::ErrorKind::UnexpectedEof
                && tail_policy == TailPolicy::Recover =>
        {
            Ok(false)
        }
        Err(error) => Err(truncated_or_io(error, context)),
    }
}

fn read_segment_header(file: &mut File) -> Result<(SegmentHeader, u64), SegmentError> {
    let mut magic = [0_u8; 8];
    file.read_exact(&mut magic)
        .map_err(|error| truncated_or_io(error, "segment magic"))?;
    if &magic != MAGIC {
        return Err(SegmentError::InvalidMagic);
    }
    let mut version = [0_u8; 2];
    file.read_exact(&mut version)
        .map_err(|error| truncated_or_io(error, "segment version"))?;
    if u16::from_le_bytes(version) != VERSION {
        return Err(SegmentError::UnsupportedVersion(u16::from_le_bytes(
            version,
        )));
    }
    let mut header_length = [0_u8; 4];
    file.read_exact(&mut header_length)
        .map_err(|error| truncated_or_io(error, "header length"))?;
    let header_length =
        usize::try_from(u32::from_le_bytes(header_length)).expect("u32 header length fits usize");
    if header_length > MAX_HEADER_BYTES {
        return Err(SegmentError::HeaderTooLarge);
    }
    let mut header = vec![0_u8; header_length];
    file.read_exact(&mut header)
        .map_err(|error| truncated_or_io(error, "segment header"))?;
    let encoded_bytes =
        u64::try_from(MAGIC.len() + 2 + 4 + header_length).expect("bounded header length fits u64");
    Ok((serde_json::from_slice(&header)?, encoded_bytes))
}

fn scan_segment(
    path: &Path,
    tail_policy: TailPolicy,
    mut observe_record: impl FnMut(RawRecord),
) -> Result<SegmentScan, SegmentError> {
    let original_bytes = fs::metadata(path)?.len();
    let mut file = File::open(path)?;
    let (header, header_bytes) = read_segment_header(&mut file)?;
    let mut records = 0_u64;
    let mut payload_bytes = 0_u64;
    let mut complete_bytes = header_bytes;
    loop {
        let mut fixed = [0_u8; FIXED_RECORD_BYTES];
        match file.read(&mut fixed[..1]) {
            Ok(0) => break,
            Ok(1) => {}
            Ok(_) => unreachable!("one-byte read returned more than one byte"),
            Err(error) => return Err(error.into()),
        }
        if !read_record_part(&mut file, &mut fixed[1..], "record header", tail_policy)? {
            return Ok(finish_scan(
                header,
                records,
                payload_bytes,
                complete_bytes,
                original_bytes,
                Some("record header"),
            ));
        }
        let kind = RecordKind::try_from(fixed[0])?;
        let wall_time_ns = u64::from_le_bytes(fixed[1..9].try_into().expect("fixed slice"));
        let monotonic_ns = u64::from_le_bytes(fixed[9..17].try_into().expect("fixed slice"));
        let connection_id = Uuid::from_slice(&fixed[17..33]).map_err(SegmentError::Uuid)?;
        let payload_length = u32::from_le_bytes(fixed[33..37].try_into().expect("fixed slice"));
        let payload_length_usize = usize::try_from(payload_length).expect("u32 payload fits usize");
        if payload_length_usize > MAX_PAYLOAD_BYTES {
            return Err(SegmentError::PayloadTooLarge(payload_length_usize));
        }
        let mut payload = vec![0_u8; payload_length_usize];
        if !read_record_part(&mut file, &mut payload, "record payload", tail_policy)? {
            return Ok(finish_scan(
                header,
                records,
                payload_bytes,
                complete_bytes,
                original_bytes,
                Some("record payload"),
            ));
        }
        let mut checksum = [0_u8; CHECKSUM_BYTES];
        if !read_record_part(&mut file, &mut checksum, "record checksum", tail_policy)? {
            return Ok(finish_scan(
                header,
                records,
                payload_bytes,
                complete_bytes,
                original_bytes,
                Some("record checksum"),
            ));
        }
        let expected = u32::from_le_bytes(checksum);
        let actual = crc32c_append(crc32c(&fixed), &payload);
        if expected != actual {
            return Err(SegmentError::Checksum { expected, actual });
        }
        records = records
            .checked_add(1)
            .ok_or(SegmentError::CounterOverflow)?;
        payload_bytes = payload_bytes
            .checked_add(u64::from(payload_length))
            .ok_or(SegmentError::CounterOverflow)?;
        complete_bytes = complete_bytes
            .checked_add(
                u64::try_from(FIXED_RECORD_BYTES + payload_length_usize + CHECKSUM_BYTES)
                    .expect("bounded record length fits u64"),
            )
            .ok_or(SegmentError::CounterOverflow)?;
        observe_record(RawRecord {
            kind,
            wall_time_ns,
            monotonic_ns,
            connection_id,
            payload,
        });
    }
    Ok(finish_scan(
        header,
        records,
        payload_bytes,
        complete_bytes,
        original_bytes,
        None,
    ))
}

/// Reads and verifies one complete segment.
///
/// # Errors
///
/// Returns an error for malformed, truncated, unsupported, checksum-invalid,
/// or unreadable segments.
pub fn verify_segment(
    path: impl AsRef<Path>,
) -> Result<(SegmentHeader, Vec<RawRecord>), SegmentError> {
    let mut records = Vec::new();
    let scan = scan_segment(path.as_ref(), TailPolicy::Reject, |record| {
        records.push(record);
    })?;
    Ok((scan.header, records))
}

/// Reads one complete segment and binds it to an exact connector contract.
///
/// # Errors
///
/// Returns an error when the format is malformed or its header schema does not
/// match the supplied connector contract.
pub fn verify_segment_for(
    path: impl AsRef<Path>,
    contract: SegmentContract,
) -> Result<(SegmentHeader, Vec<RawRecord>), SegmentError> {
    contract.validate()?;
    let (header, records) = verify_segment(path)?;
    if header.schema != contract.segment_schema {
        return Err(SegmentError::HeaderContractMismatch);
    }
    Ok((header, records))
}

/// Recovers crash-left current segments and sealed segments missing receipts.
///
/// A final incomplete record is truncated to the last checksum-verified byte.
/// Corrupt segments are retained under a quarantine name so they cannot block
/// subsequent capture or relay work.
///
/// # Errors
///
/// Returns an error when directory enumeration or a recovery filesystem
/// transaction fails. Segment-format failures are returned as quarantine
/// outcomes rather than preventing the recorder from starting.
pub fn recover_segments(
    output_directory: impl AsRef<Path>,
    shard_index: u32,
    contract: SegmentContract,
) -> Result<Vec<SegmentRecoveryOutcome>, SegmentError> {
    contract.validate()?;
    let output_directory = output_directory.as_ref();
    fs::create_dir_all(output_directory)?;
    let mut outcomes = Vec::new();
    recover_current_segments(output_directory, shard_index, contract, &mut outcomes)?;
    restore_missing_receipts(output_directory, shard_index, contract, &mut outcomes)?;
    Ok(outcomes)
}

fn recover_current_segments(
    output_directory: &Path,
    shard_index: u32,
    contract: SegmentContract,
    outcomes: &mut Vec<SegmentRecoveryOutcome>,
) -> Result<(), SegmentError> {
    for current_path in segment_paths(output_directory, shard_index, ".current")? {
        let current_name = file_name(&current_path)?.to_owned();
        let expected_opened_at = segment_opened_at(&current_name, shard_index, ".current")
            .ok_or(SegmentError::InvalidPath)?;
        let scan = match scan_segment(&current_path, TailPolicy::Recover, drop) {
            Ok(scan)
                if valid_recovery_header(
                    &scan.header,
                    shard_index,
                    expected_opened_at,
                    contract,
                ) =>
            {
                scan
            }
            Ok(_) => {
                outcomes.push(quarantine_segment(
                    output_directory,
                    &current_path,
                    "segment header does not match its shard identity".to_owned(),
                )?);
                continue;
            }
            Err(SegmentError::Io(error)) => return Err(SegmentError::Io(error)),
            Err(error) => {
                outcomes.push(quarantine_segment(
                    output_directory,
                    &current_path,
                    error.to_string(),
                )?);
                continue;
            }
        };
        let truncated_bytes = scan.original_bytes.saturating_sub(scan.complete_bytes);
        if scan.records == 0 {
            fs::remove_file(&current_path)?;
            sync_directory(output_directory)?;
            outcomes.push(SegmentRecoveryOutcome::EmptyCurrentDiscarded {
                segment: current_name,
                truncated_bytes,
            });
            continue;
        }
        if scan.truncated_context.is_some() {
            let file = OpenOptions::new().write(true).open(&current_path)?;
            file.set_len(scan.complete_bytes)?;
            file.sync_all()?;
        }
        let sealed_name = format!(
            "{}.sealed",
            current_name
                .strip_suffix(".current")
                .ok_or(SegmentError::InvalidPath)?
        );
        let sealed_path = output_directory.join(&sealed_name);
        if sealed_path.exists() {
            outcomes.push(quarantine_segment(
                output_directory,
                &current_path,
                "sealed destination already exists".to_owned(),
            )?);
            continue;
        }
        fs::rename(&current_path, &sealed_path)?;
        sync_directory(output_directory)?;
        let receipt = recovered_receipt(
            &sealed_path,
            &sealed_name,
            &scan,
            contract.receipt_schema,
            "crash_current",
            truncated_bytes,
        )?;
        persist_receipt(&sealed_path, &receipt)?;
        outcomes.push(SegmentRecoveryOutcome::CurrentSealed {
            receipt,
            truncated_bytes,
        });
    }
    Ok(())
}

fn restore_missing_receipts(
    output_directory: &Path,
    shard_index: u32,
    contract: SegmentContract,
    outcomes: &mut Vec<SegmentRecoveryOutcome>,
) -> Result<(), SegmentError> {
    for sealed_path in segment_paths(output_directory, shard_index, ".sealed")? {
        let receipt_path = sealed_path.with_extension("receipt.json");
        if receipt_path.exists() {
            continue;
        }
        let sealed_name = file_name(&sealed_path)?.to_owned();
        let expected_opened_at = segment_opened_at(&sealed_name, shard_index, ".sealed")
            .ok_or(SegmentError::InvalidPath)?;
        let scan = match scan_segment(&sealed_path, TailPolicy::Reject, drop) {
            Ok(scan)
                if valid_recovery_header(
                    &scan.header,
                    shard_index,
                    expected_opened_at,
                    contract,
                ) =>
            {
                scan
            }
            Ok(_) => {
                outcomes.push(quarantine_segment(
                    output_directory,
                    &sealed_path,
                    "segment header does not match its shard identity".to_owned(),
                )?);
                continue;
            }
            Err(SegmentError::Io(error)) => return Err(SegmentError::Io(error)),
            Err(error) => {
                outcomes.push(quarantine_segment(
                    output_directory,
                    &sealed_path,
                    error.to_string(),
                )?);
                continue;
            }
        };
        let receipt = recovered_receipt(
            &sealed_path,
            &sealed_name,
            &scan,
            contract.receipt_schema,
            "missing_receipt",
            0,
        )?;
        persist_receipt(&sealed_path, &receipt)?;
        outcomes.push(SegmentRecoveryOutcome::ReceiptRestored { receipt });
    }
    Ok(())
}

fn segment_paths(
    output_directory: &Path,
    shard_index: u32,
    suffix: &str,
) -> Result<Vec<PathBuf>, SegmentError> {
    let mut paths = Vec::new();
    for entry in fs::read_dir(output_directory)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if segment_opened_at(name, shard_index, suffix).is_some() {
            paths.push(path);
        }
    }
    paths.sort();
    Ok(paths)
}

fn segment_opened_at(name: &str, shard_index: u32, suffix: &str) -> Option<u64> {
    name.strip_prefix(&format!("shard-{shard_index}-"))?
        .strip_suffix(suffix)?
        .parse()
        .ok()
}

fn valid_recovery_header(
    header: &SegmentHeader,
    shard_index: u32,
    opened_at_ns: u64,
    contract: SegmentContract,
) -> bool {
    header.schema == contract.segment_schema
        && header.shard_index == shard_index
        && header.shard_count > shard_index
        && header.opened_at_ns == opened_at_ns
}

fn recovered_receipt(
    sealed_path: &Path,
    sealed_name: &str,
    scan: &SegmentScan,
    receipt_schema: &str,
    recovery_kind: &str,
    truncated_bytes: u64,
) -> Result<SegmentReceipt, SegmentError> {
    let (bytes, sha256) = hash_file(sealed_path)?;
    if bytes != scan.complete_bytes {
        return Err(SegmentError::LengthMismatch {
            expected: scan.complete_bytes,
            actual: bytes,
        });
    }
    let recovered_at_ns = unix_time_ns()?;
    Ok(SegmentReceipt {
        schema: receipt_schema.to_owned(),
        segment: sealed_name.to_owned(),
        sha256,
        bytes,
        records: scan.records,
        payload_bytes: scan.payload_bytes,
        opened_at_ns: scan.header.opened_at_ns,
        sealed_at_ns: recovered_at_ns,
        recovery: Some(SegmentRecoveryMetadata {
            kind: recovery_kind.to_owned(),
            truncated_bytes,
            recovered_at_ns,
        }),
    })
}

fn quarantine_segment(
    output_directory: &Path,
    path: &Path,
    reason: String,
) -> Result<SegmentRecoveryOutcome, SegmentError> {
    let segment = file_name(path)?.to_owned();
    let quarantine = format!("{segment}.quarantined-{}", Uuid::new_v4().simple());
    let quarantine_path = output_directory.join(&quarantine);
    if quarantine_path.exists() {
        return Err(SegmentError::QuarantineCollision);
    }
    fs::rename(path, quarantine_path)?;
    sync_directory(output_directory)?;
    Ok(SegmentRecoveryOutcome::Quarantined {
        segment,
        quarantine,
        reason,
    })
}

fn file_name(path: &Path) -> Result<&str, SegmentError> {
    path.file_name()
        .and_then(|name| name.to_str())
        .ok_or(SegmentError::InvalidPath)
}

fn hash_file(path: &Path) -> Result<(u64, String), SegmentError> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut bytes = 0_u64;
    let mut buffer = vec![0_u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        bytes = bytes
            .checked_add(u64::try_from(read).expect("buffer length fits u64"))
            .ok_or(SegmentError::CounterOverflow)?;
    }
    Ok((bytes, hex::encode(hasher.finalize())))
}

fn persist_receipt(sealed_path: &Path, receipt: &SegmentReceipt) -> Result<(), SegmentError> {
    let receipt_path = sealed_path.with_extension("receipt.json");
    let receipt_temporary = receipt_path.with_extension("receipt.json.partial");
    if receipt_path.exists() {
        return Err(SegmentError::ReceiptAlreadyExists);
    }
    if receipt_temporary.exists() {
        fs::remove_file(&receipt_temporary)?;
    }
    let mut receipt_file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&receipt_temporary)?;
    serde_json::to_writer(&mut receipt_file, receipt)?;
    receipt_file.write_all(b"\n")?;
    receipt_file.sync_all()?;
    fs::rename(receipt_temporary, receipt_path)?;
    sync_directory(sealed_path.parent().ok_or(SegmentError::InvalidPath)?)
}

/// Current Unix time in nanoseconds.
///
/// # Errors
///
/// Returns an error when the clock precedes the Unix epoch or the timestamp
/// cannot fit the segment format.
pub fn unix_time_ns() -> Result<u64, SegmentError> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(SegmentError::Clock)?
        .as_nanos();
    u64::try_from(nanos).map_err(|_| SegmentError::ClockOverflow)
}

fn sync_directory(directory: &Path) -> Result<(), SegmentError> {
    File::open(directory)?.sync_all()?;
    Ok(())
}

fn truncated_or_io(error: std::io::Error, context: &'static str) -> SegmentError {
    if error.kind() == std::io::ErrorKind::UnexpectedEof {
        SegmentError::Truncated(context)
    } else {
        SegmentError::Io(error)
    }
}

fn valid_schema_identity(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'/' | b'-')
        })
}

/// Raw segment error.
#[derive(Debug, thiserror::Error)]
pub enum SegmentError {
    /// Filesystem operation failed.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// JSON header or receipt failed.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    /// System clock preceded Unix epoch.
    #[error("system clock error: {0}")]
    Clock(#[from] std::time::SystemTimeError),
    /// UUID bytes were malformed.
    #[error("UUID error: {0}")]
    Uuid(uuid::Error),
    /// Segment magic was not recognized.
    #[error("invalid segment magic")]
    InvalidMagic,
    /// Segment version is unsupported.
    #[error("unsupported segment version {0}")]
    UnsupportedVersion(u16),
    /// Record kind is unsupported.
    #[error("unknown record kind {0}")]
    UnknownRecordKind(u8),
    /// Payload exceeded the recorder safety bound.
    #[error("payload has {0} bytes and exceeds the safety bound")]
    PayloadTooLarge(usize),
    /// Header could not fit the format length field.
    #[error("segment header is too large")]
    HeaderTooLarge,
    /// Connector-owned segment or receipt schema is not a bounded identity.
    #[error("segment contract contains an invalid schema identity")]
    InvalidContract,
    /// The segment header does not match its connector-owned contract.
    #[error("segment header does not match the supplied contract")]
    HeaderContractMismatch,
    /// A byte or record counter overflowed.
    #[error("segment counter overflow")]
    CounterOverflow,
    /// A path did not have a valid UTF-8 file name.
    #[error("invalid segment path")]
    InvalidPath,
    /// Recovery found a destination that would overwrite retained evidence.
    #[error("segment quarantine destination already exists")]
    QuarantineCollision,
    /// A final receipt already exists for the same immutable segment.
    #[error("segment receipt already exists")]
    ReceiptAlreadyExists,
    /// Segment bytes changed while recovery was sealing the file.
    #[error("segment length mismatch: expected {expected}, got {actual}")]
    LengthMismatch {
        /// Length proven by record scanning.
        expected: u64,
        /// Length observed while hashing.
        actual: u64,
    },
    /// A writer with records cannot be discarded.
    #[error("refusing to discard a non-empty current segment")]
    DiscardNonEmpty,
    /// Unix nanoseconds do not fit the v1 format.
    #[error("wall clock does not fit segment format")]
    ClockOverflow,
    /// The segment ended inside a record.
    #[error("truncated segment while reading {0}")]
    Truncated(&'static str),
    /// Record checksum did not match.
    #[error("record checksum mismatch: expected {expected}, got {actual}")]
    Checksum {
        /// Stored checksum.
        expected: u32,
        /// Recomputed checksum.
        actual: u32,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_CONTRACT: SegmentContract = SegmentContract::new(
        "carrack-test-raw-segment/v1",
        "carrack-test-segment-receipt/v1",
    );

    #[test]
    fn incremental_record_checksum_matches_the_v1_contiguous_encoding() {
        let fixed = [0x5a_u8; FIXED_RECORD_BYTES];
        let payload = b"exact application payload";
        let mut contiguous = Vec::from(fixed);
        contiguous.extend_from_slice(payload);
        assert_eq!(crc32c_append(crc32c(&fixed), payload), crc32c(&contiguous));
    }

    #[test]
    fn generic_header_keeps_the_deployed_v1_wire_names() {
        let header = SegmentHeader {
            schema: TEST_CONTRACT.segment_schema.to_owned(),
            recorder_identity: "test".to_owned(),
            shard_index: 0,
            shard_count: 1,
            selection_digest: "selection".to_owned(),
            members: vec!["stream-1".to_owned()],
            opened_at_ns: 42,
        };
        let value = serde_json::to_value(header).expect("serialize header");
        assert_eq!(value["catalog_digest"], "selection");
        assert_eq!(value["markets"][0], "stream-1");
        assert!(value.get("selection_digest").is_none());
        assert!(value.get("members").is_none());
    }

    #[test]
    fn writer_refuses_a_header_from_another_connector() {
        let directory = tempfile::tempdir().expect("tempdir");
        let header = SegmentHeader {
            schema: "carrack-other-raw-segment/v1".to_owned(),
            recorder_identity: "test".to_owned(),
            shard_index: 0,
            shard_count: 1,
            selection_digest: "selection".to_owned(),
            members: vec!["stream-1".to_owned()],
            opened_at_ns: 42,
        };
        assert!(matches!(
            SegmentWriter::open(
                directory.path(),
                TEST_CONTRACT,
                header,
                1024,
                Duration::from_secs(1)
            ),
            Err(SegmentError::HeaderContractMismatch)
        ));
    }

    #[test]
    fn segment_round_trips_exact_payload_bytes() {
        let directory = tempfile::tempdir().expect("tempdir");
        let opened_at_ns = unix_time_ns().expect("clock");
        let header = SegmentHeader {
            schema: TEST_CONTRACT.segment_schema.to_owned(),
            recorder_identity: "test".to_owned(),
            shard_index: 0,
            shard_count: 2,
            selection_digest: "digest".to_owned(),
            members: vec!["member-1".to_owned()],
            opened_at_ns,
        };
        let mut writer = SegmentWriter::open(
            directory.path(),
            TEST_CONTRACT,
            header.clone(),
            32 * 1024 * 1024,
            Duration::from_mins(5),
        )
        .expect("open");
        let record = RawRecord {
            kind: RecordKind::Text,
            wall_time_ns: opened_at_ns,
            monotonic_ns: 42,
            connection_id: Uuid::nil(),
            payload: b"{\n  \"number\": 1.00\n}".to_vec(),
        };
        writer.append(&record).expect("append");
        let receipt = writer.seal().expect("seal");
        let path = directory.path().join(receipt.segment);
        let (actual_header, actual_records) = verify_segment(path).expect("verify");
        assert_eq!(actual_header.selection_digest, header.selection_digest);
        assert_eq!(receipt.schema, TEST_CONTRACT.receipt_schema);
        assert_eq!(actual_records, vec![record]);
    }

    #[test]
    fn checksum_corruption_is_rejected() {
        let directory = tempfile::tempdir().expect("tempdir");
        let opened_at_ns = unix_time_ns().expect("clock");
        let header = SegmentHeader {
            schema: TEST_CONTRACT.segment_schema.to_owned(),
            recorder_identity: "test".to_owned(),
            shard_index: 0,
            shard_count: 1,
            selection_digest: "digest".to_owned(),
            members: vec!["member-1".to_owned()],
            opened_at_ns,
        };
        let mut writer = SegmentWriter::open(
            directory.path(),
            TEST_CONTRACT,
            header,
            32 * 1024 * 1024,
            Duration::from_mins(5),
        )
        .expect("open");
        writer
            .append(&RawRecord {
                kind: RecordKind::Text,
                wall_time_ns: opened_at_ns,
                monotonic_ns: 0,
                connection_id: Uuid::nil(),
                payload: b"payload".to_vec(),
            })
            .expect("append");
        let receipt = writer.seal().expect("seal");
        let path = directory.path().join(receipt.segment);
        let mut bytes = fs::read(&path).expect("read");
        let last_payload_byte = bytes.len() - CHECKSUM_BYTES - 1;
        bytes[last_payload_byte] ^= 1;
        fs::write(&path, bytes).expect("write corruption");
        assert!(matches!(
            verify_segment(path),
            Err(SegmentError::Checksum { .. })
        ));
    }

    #[test]
    fn partial_record_is_rejected() {
        let directory = tempfile::tempdir().expect("tempdir");
        let opened_at_ns = unix_time_ns().expect("clock");
        let header = SegmentHeader {
            schema: TEST_CONTRACT.segment_schema.to_owned(),
            recorder_identity: "test".to_owned(),
            shard_index: 0,
            shard_count: 1,
            selection_digest: "digest".to_owned(),
            members: vec!["member-1".to_owned()],
            opened_at_ns,
        };
        let writer = SegmentWriter::open(
            directory.path(),
            TEST_CONTRACT,
            header,
            32 * 1024 * 1024,
            Duration::from_mins(5),
        )
        .expect("open");
        let path = writer.current_path.clone();
        drop(writer);
        OpenOptions::new()
            .append(true)
            .open(&path)
            .expect("open current")
            .write_all(&[RecordKind::Text as u8])
            .expect("write partial record");
        assert!(matches!(
            verify_segment(path),
            Err(SegmentError::Truncated("record header"))
        ));
    }

    #[test]
    fn startup_recovery_truncates_only_the_incomplete_final_record() {
        let directory = tempfile::tempdir().expect("tempdir");
        let opened_at_ns = unix_time_ns().expect("clock");
        let header = SegmentHeader {
            schema: TEST_CONTRACT.segment_schema.to_owned(),
            recorder_identity: "test".to_owned(),
            shard_index: 0,
            shard_count: 1,
            selection_digest: "digest".to_owned(),
            members: vec!["member-1".to_owned()],
            opened_at_ns,
        };
        let record = RawRecord {
            kind: RecordKind::Text,
            wall_time_ns: opened_at_ns,
            monotonic_ns: 1,
            connection_id: Uuid::nil(),
            payload: b"complete".to_vec(),
        };
        let mut writer = SegmentWriter::open(
            directory.path(),
            TEST_CONTRACT,
            header,
            32 * 1024 * 1024,
            Duration::from_mins(5),
        )
        .expect("open");
        writer.append(&record).expect("append");
        let current_path = writer.current_path.clone();
        let complete_bytes = writer.bytes();
        drop(writer);
        OpenOptions::new()
            .append(true)
            .open(current_path)
            .expect("open crash tail")
            .write_all(&[RecordKind::Text as u8, 0, 1])
            .expect("write crash tail");

        let outcomes = recover_segments(directory.path(), 0, TEST_CONTRACT).expect("recover");
        let SegmentRecoveryOutcome::CurrentSealed {
            receipt,
            truncated_bytes,
        } = &outcomes[0]
        else {
            panic!("expected recovered current segment");
        };
        assert_eq!(*truncated_bytes, 3);
        assert_eq!(receipt.bytes, complete_bytes);
        assert_eq!(receipt.records, 1);
        assert_eq!(
            receipt
                .recovery
                .as_ref()
                .map(|recovery| recovery.kind.as_str()),
            Some("crash_current")
        );
        let (_, records) = verify_segment(directory.path().join(&receipt.segment)).expect("verify");
        assert_eq!(records, vec![record]);
    }

    #[test]
    fn startup_recovery_reconstructs_a_missing_sealed_receipt() {
        let directory = tempfile::tempdir().expect("tempdir");
        let opened_at_ns = unix_time_ns().expect("clock");
        let header = SegmentHeader {
            schema: TEST_CONTRACT.segment_schema.to_owned(),
            recorder_identity: "test".to_owned(),
            shard_index: 0,
            shard_count: 1,
            selection_digest: "digest".to_owned(),
            members: vec!["member-1".to_owned()],
            opened_at_ns,
        };
        let mut writer = SegmentWriter::open(
            directory.path(),
            TEST_CONTRACT,
            header,
            32 * 1024 * 1024,
            Duration::from_mins(5),
        )
        .expect("open");
        writer
            .append(&RawRecord {
                kind: RecordKind::Binary,
                wall_time_ns: opened_at_ns,
                monotonic_ns: 2,
                connection_id: Uuid::nil(),
                payload: vec![0, 1, 2],
            })
            .expect("append");
        let original = writer.seal().expect("seal");
        let sealed_path = directory.path().join(&original.segment);
        fs::remove_file(sealed_path.with_extension("receipt.json")).expect("remove receipt");

        let outcomes = recover_segments(directory.path(), 0, TEST_CONTRACT).expect("recover");
        let SegmentRecoveryOutcome::ReceiptRestored { receipt } = &outcomes[0] else {
            panic!("expected restored receipt");
        };
        assert_eq!(receipt.sha256, original.sha256);
        assert_eq!(receipt.records, original.records);
        assert_eq!(
            receipt
                .recovery
                .as_ref()
                .map(|recovery| recovery.kind.as_str()),
            Some("missing_receipt")
        );
        let persisted: SegmentReceipt = serde_json::from_slice(
            &fs::read(sealed_path.with_extension("receipt.json")).expect("read receipt"),
        )
        .expect("decode receipt");
        assert_eq!(persisted.sha256, original.sha256);
    }

    #[test]
    fn startup_recovery_quarantines_corruption_without_blocking_new_capture() {
        let directory = tempfile::tempdir().expect("tempdir");
        let opened_at_ns = unix_time_ns().expect("clock");
        let header = SegmentHeader {
            schema: TEST_CONTRACT.segment_schema.to_owned(),
            recorder_identity: "test".to_owned(),
            shard_index: 0,
            shard_count: 1,
            selection_digest: "digest".to_owned(),
            members: vec!["member-1".to_owned()],
            opened_at_ns,
        };
        let mut writer = SegmentWriter::open(
            directory.path(),
            TEST_CONTRACT,
            header,
            32 * 1024 * 1024,
            Duration::from_mins(5),
        )
        .expect("open");
        writer
            .append(&RawRecord {
                kind: RecordKind::Text,
                wall_time_ns: opened_at_ns,
                monotonic_ns: 0,
                connection_id: Uuid::nil(),
                payload: b"payload".to_vec(),
            })
            .expect("append");
        let current_path = writer.current_path.clone();
        drop(writer);
        let mut bytes = fs::read(&current_path).expect("read current");
        let payload_byte = bytes.len() - CHECKSUM_BYTES - 1;
        bytes[payload_byte] ^= 1;
        fs::write(current_path, bytes).expect("write corruption");

        let outcomes = recover_segments(directory.path(), 0, TEST_CONTRACT).expect("recover");
        assert!(matches!(
            &outcomes[0],
            SegmentRecoveryOutcome::Quarantined { reason, .. }
                if reason.contains("checksum")
        ));
        let replacement = SegmentHeader {
            schema: TEST_CONTRACT.segment_schema.to_owned(),
            recorder_identity: "replacement".to_owned(),
            shard_index: 0,
            shard_count: 1,
            selection_digest: "digest".to_owned(),
            members: vec!["member-1".to_owned()],
            opened_at_ns: unix_time_ns().expect("replacement clock"),
        };
        SegmentWriter::open(
            directory.path(),
            TEST_CONTRACT,
            replacement,
            32 * 1024 * 1024,
            Duration::from_mins(5),
        )
        .expect("new capture opens after quarantine");
    }
}
