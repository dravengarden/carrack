//! Receipt-selected immutable layout for the Hyperliquid raw recorder. This
//! adapter has no filesystem, storage, admission, or retirement authority.
//!
//! Control has already anti-joined the *fully accepted* pairs against the
//! activation snapshot and allocated intake sequences. A batch manifest is
//! evidence for those pairs, NOT permission to include the rest of the batch.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context as _, Result, ensure};
use carrack_backup_layout::{
    AnnotationValue, LayoutPlan, MemberDescriptor, ScalarValue, SegmentPlan, evaluate_layout,
    logical_member_id, plan_incremental_segments,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

/// Frozen policy reference for both registered raw realtime feeds.
pub const LAYOUT_REF: &str = "hyperliquid-realtime/v1";
/// Opaque sealed recorder wire; message schemas are not inspected.
pub const RAW_SCHEMA: &str = "carrack-hyperliquid-raw-segment/v1";
/// Exact upper bound of the shadow window authority contract.
pub const MAX_WINDOW_MEMBERS: usize = 4096;
const MAX_BATCH_MEMBERS: usize = 256;
const MAX_BATCH_MANIFEST_BYTES: usize = 1024 * 1024;
const MAX_WINDOW_EVIDENCE_BYTES: usize = 64 * MAX_BATCH_MANIFEST_BYTES;
const MAX_D1_INTEGER: u64 = (1 << 53) - 1;
pub(super) const STREAM_FIELD: u16 = 3;
pub(super) const INTAKE_FIELD: u16 = 4;

/// The exact source registration from the approved shadow enrollment.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RawStreamScope {
    /// Registered original (not shadow) dataset.
    pub source_dataset_id: String,
    /// Registered continuous stream within that dataset.
    pub stream_id: String,
    /// Approved immutable provider layout reference.
    pub layout_spec_ref: String,
}

impl RawStreamScope {
    /// Validate the closed provider namespace and layout revision.
    ///
    /// # Errors
    /// Returns an error for an unsupported scope or revision.
    pub fn validate(&self) -> Result<()> {
        ensure!(
            safe_id(&self.source_dataset_id)
                && safe_id(&self.stream_id)
                && self.layout_spec_ref == LAYOUT_REF,
            "unsupported Hyperliquid raw-stream layout: {self:?}"
        );
        Ok(())
    }

    /// Preserve the original segment's relative path in a provider/stream
    /// namespace, never a shadow archive or event-time bucket.
    ///
    /// # Errors
    /// Returns an error for an unsafe or non-sealed segment path.
    pub fn logical_path(&self, segment: &str) -> Result<String> {
        self.validate()?;
        ensure!(
            portable(segment) && segment.ends_with(".sealed"),
            "invalid raw segment path {segment:?}"
        );
        Ok(format!(
            "hyperliquid/raw/realtime/{}/{segment}",
            self.stream_id
        ))
    }
}

/// The exact Control `AcceptedPair` projection. Field order is the M1
/// canonical typed JSON commitment, including the materialization attempt.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AcceptedPair {
    /// Registered stream.
    pub stream_id: String,
    /// Immutable segment stream receipt key.
    pub receipt_key: String,
    /// Digest of the typed upload receipt indexed at batch seal.
    pub receipt_sha256_hex: String,
    /// Immutable batch task.
    pub batch_task_id: String,
    /// Exact accepted materialization attempt.
    pub materialization_attempt: u64,
    /// Digest of the accepted materialization receipt.
    pub materialization_receipt_sha256_hex: String,
}

/// Control's finite pending-member projection. The claim revision is a
/// mutable CAS token, not source identity or a layout input.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PendingMember {
    /// Shadow-owned monotonic intake sequence.
    pub intake_seq: u64,
    /// Exact current claim revision for reservation CAS.
    pub expected_claim_revision: u64,
    /// Fully accepted receipt identities.
    pub accepted_pair: AcceptedPair,
}

/// Exact typed receipt as serialized by the segment-stream batch sealer.
/// Kept here as a metadata projection so the provider does not depend on
/// the transfer runtime or a storage SDK.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SegmentReceipt {
    /// Receipt schema.
    pub schema: String,
    /// Original sealed segment path.
    pub segment: String,
    /// Transport encoding.
    pub encoding: String,
    /// SHA-256 of the original opaque bytes.
    pub uncompressed_sha256: String,
    /// Original byte length.
    pub uncompressed_bytes: u64,
    /// Accepted transport body SHA-256.
    pub compressed_sha256: String,
    /// Accepted transport body byte length.
    pub compressed_bytes: u64,
    /// Recorder record count.
    pub records: u64,
    /// Original source opening time in nanoseconds.
    pub opened_at_ns: u64,
    /// Original source sealing time in nanoseconds.
    pub sealed_at_ns: u64,
    /// Original bucket identity (not a credential).
    pub bucket: String,
    /// Original opaque object key.
    pub object_key: String,
    /// Immutable receipt key.
    pub receipt_key: String,
    /// Accepted destination `ETag`, if recorded.
    pub destination_etag: Option<String>,
    /// Original completion timestamp. Not used for selection.
    pub completed_at: String,
}

/// Exact accepted upload-set membership in its original wire order.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UploadSet {
    /// Upload-set schema identity.
    pub schema: String,
    /// Complete receipt membership, sorted by original segment path.
    pub receipts: Vec<SegmentReceipt>,
}

/// Non-secret fields used by Control's accepted materialization digest.
/// Sorted field order matches its canonical JSON object hash.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MaterializationIdentity {
    /// Accepted task attempt.
    pub attempt: u64,
    /// Accepted materializer generation.
    pub hawk_executor_generation: u64,
    /// Accepted materializer identity.
    pub hawk_executor_id: String,
    /// Materialization kind.
    pub materialization_kind: String,
    /// Total exact verified original bytes.
    pub materialized_bytes: u64,
    /// Receipt schema.
    pub receipt_schema: String,
    /// Exact verified member count.
    pub segment_count: u64,
    /// Accepted task identity.
    pub task_id: String,
    /// Accepted upload-set bucket.
    pub upload_set_bucket: String,
    /// Exact manifest bytes.
    pub upload_set_bytes: u64,
    /// Accepted upload-set key.
    pub upload_set_object_key: String,
    /// Exact typed upload-set digest.
    pub upload_set_sha256_hex: String,
}

/// Full batch evidence, provided by the assigned-work lane. A window may
/// select a subset of a batch, but a shortened or altered batch is invalid.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AcceptedBatch {
    /// Exact accepted materialization metadata.
    pub materialization: MaterializationIdentity,
    /// Exact original immutable manifest preimage.
    pub upload_set: UploadSet,
}

fn sha(bytes: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn safe_id(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && !matches!(value, "." | "..")
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn portable(value: &str) -> bool {
    (1..=1024).contains(&value.len())
        && !value.contains(['\\', ':'])
        && !value.chars().any(char::is_control)
        && value
            .split('/')
            .all(|part| !matches!(part, "" | "." | ".."))
}

impl SegmentReceipt {
    fn original_path(&self) -> Result<String> {
        let suffix = format!("/receipts/{}.upload.json", self.segment);
        let prefix = self.receipt_key.strip_suffix(&suffix).with_context(|| {
            format!(
                "raw receipt path conflicts with original segment: {}",
                self.receipt_key
            )
        })?;
        ensure!(
            portable(prefix)
                && portable(&self.segment)
                && self.object_key
                    == format!(
                        "{prefix}/segments/{}.carrack-segment.zst",
                        self.uncompressed_sha256
                    ),
            "raw receipt/object namespace conflict: {}",
            self.receipt_key
        );
        // Different recorder generations can reuse a shard/timestamp
        // filename. Preserve the producer prefix as part of immutable
        // logical identity, not just the leaf name or batch task.
        Ok(format!("{prefix}/{}", self.segment))
    }
}

impl AcceptedBatch {
    fn verify(&self, scope: &RawStreamScope) -> Result<(String, usize)> {
        let m = &self.materialization;
        ensure!(
            (1..=MAX_BATCH_MEMBERS).contains(&self.upload_set.receipts.len()),
            "invalid batch membership count for {}",
            m.task_id
        );
        let bytes = serde_json::to_vec(&self.upload_set)?;
        let manifest_sha = sha(&bytes);
        let task_digest = sha(format!(
            "segment-stream-task:v1\0{}\0{manifest_sha}",
            scope.stream_id
        ));
        ensure!(
            m.task_id == format!("task_{}", &task_digest[..40])
                && (1..=MAX_D1_INTEGER).contains(&m.attempt)
                && (1..=MAX_D1_INTEGER).contains(&m.hawk_executor_generation)
                && safe_id(&m.hawk_executor_id)
                && m.materialization_kind == "segment_upload_set"
                && m.receipt_schema == "carrack-segment-materialization/v1"
                && portable(&m.upload_set_bucket)
                && portable(&m.upload_set_object_key)
                && bytes.len() <= MAX_BATCH_MANIFEST_BYTES
                && m.upload_set_bytes == bytes.len() as u64
                && m.upload_set_sha256_hex == manifest_sha
                && self.upload_set.schema == "carrack-segment-upload-set/v1"
                && (1..=MAX_BATCH_MEMBERS).contains(&self.upload_set.receipts.len())
                && m.segment_count == self.upload_set.receipts.len() as u64,
            "materialization or exact upload-set identity mismatch for {}",
            m.task_id
        );
        let mut total = 0_u64;
        let mut keys = BTreeSet::new();
        let mut previous: Option<&str> = None;
        for r in &self.upload_set.receipts {
            ensure!(
                r.schema == "carrack-segment-upload-receipt/v1"
                    && r.encoding == "zstd"
                    && r.bucket == m.upload_set_bucket
                    && portable(&r.object_key)
                    && portable(&r.receipt_key)
                    && keys.insert(&r.receipt_key)
                    && previous.is_none_or(|p| p < r.segment.as_str())
                    && digest(&r.uncompressed_sha256)
                    && digest(&r.compressed_sha256)
                    && (1..=MAX_D1_INTEGER).contains(&r.uncompressed_bytes)
                    && (1..=MAX_D1_INTEGER).contains(&r.compressed_bytes)
                    && r.opened_at_ns <= r.sealed_at_ns
                    && r.sealed_at_ns < i64::MAX as u64,
                "invalid/duplicate upload receipt {} in {}",
                r.receipt_key,
                m.task_id
            );
            scope.logical_path(&r.original_path()?)?;
            previous = Some(&r.segment);
            total = total
                .checked_add(r.uncompressed_bytes)
                .context("batch byte overflow")?;
        }
        ensure!(
            total == m.materialized_bytes && total <= MAX_D1_INTEGER,
            "materialized byte total mismatch for {}",
            m.task_id
        );
        Ok((sha(serde_json::to_vec(m)?), bytes.len()))
    }
}

/// One exact selected member and its original descriptor.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RawWindowMember {
    /// Monotonic Control intake identity (not an event-time cursor).
    pub intake_seq: u64,
    /// Exact accepted receipt pair.
    pub accepted_pair: AcceptedPair,
    /// Original producer metadata, including the exact source times and path.
    pub receipt: SegmentReceipt,
    /// Provider-owned immutable source descriptor.
    pub descriptor: MemberDescriptor,
}

/// Deterministic classification of one finite exact selection. No later
/// arrival can append to this document; it requires a new window.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RawWindowPlan {
    /// Exact registered scope.
    pub scope: RawStreamScope,
    /// Intake-ordered selected members.
    pub members: Vec<RawWindowMember>,
    /// Frozen layout spec, member and record commitments.
    pub layout: LayoutPlan,
    /// Frozen immutable semantic segments and their ordering.
    pub segments: SegmentPlan,
}

fn describe(
    scope: &RawStreamScope,
    pending: &PendingMember,
    r: &SegmentReceipt,
) -> Result<MemberDescriptor> {
    let path = scope.logical_path(&r.original_path()?)?;
    let logical_member_id = logical_member_id(
        "hyperliquid",
        &scope.source_dataset_id,
        &path,
        &r.uncompressed_sha256,
    )?;
    Ok(MemberDescriptor {
        provider_id: "hyperliquid".into(),
        logical_member_id,
        logical_path: path,
        source_dataset_id: scope.source_dataset_id.clone(),
        physical_format: "opaque".into(),
        provider_schema_id: RAW_SCHEMA.into(),
        event_start_utc_ns: i64::try_from(r.opened_at_ns)?,
        // A sealing timestamp is inclusive; even a zero-duration segment
        // therefore has a representable half-open interval.
        event_end_utc_ns: i64::try_from(r.sealed_at_ns)? + 1,
        bytes: r.uncompressed_bytes,
        sha256: r.uncompressed_sha256.clone(),
        source_identity: format!(
            "segment-receipt-pair:{}",
            sha(serde_json::to_vec(&pending.accepted_pair)?)
        ),
        annotations: vec![
            AnnotationValue {
                field_id: STREAM_FIELD,
                value: ScalarValue::Utf8(scope.stream_id.clone()),
            },
            AnnotationValue {
                field_id: INTAKE_FIELD,
                value: ScalarValue::UnsignedInteger(pending.intake_seq),
            },
        ],
    })
}

/// Classify exactly the selected Control intake (and no unselected member).
/// Complete batch evidence must reproduce both receipt digests and membership.
///
/// # Errors
/// Missing, changed, duplicate, out-of-scope or noncanonical inputs fail
/// with the offending identity. A layout conflict is never silently skipped.
#[expect(
    clippy::too_many_lines,
    reason = "validate exact batch membership and selected intake before layout evaluation"
)]
pub fn plan_window(
    scope: &RawStreamScope,
    selected: &[PendingMember],
    batches: &[AcceptedBatch],
) -> Result<RawWindowPlan> {
    scope.validate()?;
    ensure!(
        (1..=MAX_WINDOW_MEMBERS).contains(&selected.len())
            && (1..=selected.len()).contains(&batches.len()),
        "invalid finite raw-window selection/evidence count"
    );
    let mut by_task = BTreeMap::new();
    let mut total_evidence = 0_usize;
    for batch in batches {
        let (materialization_digest, bytes) = batch.verify(scope)?;
        total_evidence = total_evidence
            .checked_add(bytes)
            .context("batch evidence overflow")?;
        ensure!(
            total_evidence <= MAX_WINDOW_EVIDENCE_BYTES,
            "raw-window evidence byte ceiling"
        );
        ensure!(
            by_task
                .insert(
                    batch.materialization.task_id.as_str(),
                    (batch, materialization_digest)
                )
                .is_none(),
            "duplicate batch evidence {}",
            batch.materialization.task_id
        );
    }
    let mut used = BTreeSet::new();
    let mut receipt_keys = BTreeSet::new();
    let mut paths = BTreeSet::new();
    let mut previous = 0;
    let mut members = Vec::with_capacity(selected.len());
    for pending in selected {
        let pair = &pending.accepted_pair;
        ensure!(
            pending.intake_seq > previous
                && pending.intake_seq <= MAX_D1_INTEGER
                && pending.expected_claim_revision <= MAX_D1_INTEGER
                && pair.stream_id == scope.stream_id
                && receipt_keys.insert(&pair.receipt_key),
            "duplicate, reordered or out-of-scope intake {}: {}",
            pending.intake_seq,
            pair.receipt_key
        );
        previous = pending.intake_seq;
        let (batch, materialization_digest) =
            by_task.get(pair.batch_task_id.as_str()).with_context(|| {
                format!(
                    "missing batch for intake {}: {}",
                    pending.intake_seq, pair.batch_task_id
                )
            })?;
        ensure!(
            batch.materialization.attempt == pair.materialization_attempt
                && materialization_digest == &pair.materialization_receipt_sha256_hex,
            "materialization receipt drift for intake {}: {}",
            pending.intake_seq,
            pair.batch_task_id
        );
        used.insert(&pair.batch_task_id);
        let receipt = batch
            .upload_set
            .receipts
            .iter()
            .find(|r| r.receipt_key == pair.receipt_key)
            .with_context(|| {
                format!(
                    "missing exact receipt for intake {}: {}",
                    pending.intake_seq, pair.receipt_key
                )
            })?;
        ensure!(
            sha(serde_json::to_vec(receipt)?) == pair.receipt_sha256_hex,
            "segment receipt digest drift for intake {}: {}",
            pending.intake_seq,
            pair.receipt_key
        );
        let descriptor = describe(scope, pending, receipt)?;
        ensure!(
            paths.insert(descriptor.logical_path.clone()),
            "provider layout path conflict: {} (receipt {})",
            descriptor.logical_path,
            pair.receipt_key
        );
        members.push(RawWindowMember {
            intake_seq: pending.intake_seq,
            accepted_pair: pair.clone(),
            receipt: receipt.clone(),
            descriptor,
        });
    }
    ensure!(
        used.len() == by_task.len(),
        "unselected batch evidence in finite raw window"
    );
    for path in &paths {
        ensure!(
            !path
                .match_indices('/')
                .any(|(index, _)| paths.contains(&path[..index])),
            "provider layout file/directory conflict: {path}"
        );
    }
    let descriptors: Vec<_> = members.iter().map(|m| m.descriptor.clone()).collect();
    let layout = evaluate_layout(
        &super::backup_layout::realtime_layout(&scope.source_dataset_id),
        &descriptors,
    )?;
    let segments = plan_incremental_segments(&layout, &[])?;
    Ok(RawWindowPlan {
        scope: scope.clone(),
        members,
        layout,
        segments,
    })
}

impl RawWindowPlan {
    /// Revalidate a frozen window against its original exact authority.
    ///
    /// # Errors
    /// Any changed selection, original metadata, layout or ordering fails.
    pub fn verify(&self, selected: &[PendingMember], batches: &[AcceptedBatch]) -> Result<()> {
        ensure!(
            *self == plan_window(&self.scope, selected, batches)?,
            "frozen raw-window membership or layout conflict (expected root {})",
            self.layout.member_root
        );
        Ok(())
    }

    /// Plan immutable additional contributions when the caller has an exact
    /// cumulative member set and exact predecessor IDs. Ordinary shadow
    /// preparation uses the finite pending selection instead, not history.
    ///
    /// # Errors
    /// Rejects duplicate/absent predecessor IDs and invalid frozen layouts.
    pub fn incremental_segments(&self, predecessor_member_ids: &[String]) -> Result<SegmentPlan> {
        Ok(plan_incremental_segments(
            &self.layout,
            predecessor_member_ids,
        )?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope() -> RawStreamScope {
        RawStreamScope {
            source_dataset_id: "hyperliquid-realtime".into(),
            stream_id: "raw-feed".into(),
            layout_spec_ref: LAYOUT_REF.into(),
        }
    }

    fn receipt(prefix: &str, opened: u64, digest_byte: u8) -> SegmentReceipt {
        let segment = format!("shard-0-{opened}.sealed");
        let hash = sha([digest_byte]);
        SegmentReceipt {
            schema: "carrack-segment-upload-receipt/v1".into(),
            segment: segment.clone(),
            encoding: "zstd".into(),
            uncompressed_sha256: hash.clone(),
            uncompressed_bytes: 1,
            compressed_sha256: sha([digest_byte, 1]),
            compressed_bytes: 2,
            records: 1,
            opened_at_ns: opened,
            sealed_at_ns: opened + 10,
            bucket: "raw-bucket".into(),
            object_key: format!("{prefix}/segments/{hash}.carrack-segment.zst"),
            receipt_key: format!("{prefix}/receipts/{segment}.upload.json"),
            destination_etag: Some("a".repeat(32)),
            completed_at: "2026-01-01T00:00:00Z".into(),
        }
    }

    fn batch(mut receipts: Vec<SegmentReceipt>) -> AcceptedBatch {
        receipts.sort_by(|a, b| a.segment.cmp(&b.segment));
        let upload_set = UploadSet {
            schema: "carrack-segment-upload-set/v1".into(),
            receipts,
        };
        let bytes = serde_json::to_vec(&upload_set).unwrap();
        let hash = sha(&bytes);
        let task = sha(format!(
            "segment-stream-task:v1\0{}\0{hash}",
            scope().stream_id
        ));
        AcceptedBatch {
            materialization: MaterializationIdentity {
                attempt: 1,
                hawk_executor_generation: 2,
                hawk_executor_id: "hawk".into(),
                materialization_kind: "segment_upload_set".into(),
                materialized_bytes: upload_set
                    .receipts
                    .iter()
                    .map(|r| r.uncompressed_bytes)
                    .sum(),
                receipt_schema: "carrack-segment-materialization/v1".into(),
                segment_count: upload_set.receipts.len() as u64,
                task_id: format!("task_{}", &task[..40]),
                upload_set_bucket: "raw-bucket".into(),
                upload_set_bytes: bytes.len() as u64,
                upload_set_object_key: format!("batch/{hash}.upload-set.json"),
                upload_set_sha256_hex: hash,
            },
            upload_set,
        }
    }

    fn admitted(batch: &AcceptedBatch, index: usize, seq: u64) -> PendingMember {
        let receipt = &batch.upload_set.receipts[index];
        PendingMember {
            intake_seq: seq,
            expected_claim_revision: 0,
            accepted_pair: AcceptedPair {
                stream_id: scope().stream_id,
                receipt_key: receipt.receipt_key.clone(),
                receipt_sha256_hex: sha(serde_json::to_vec(receipt).unwrap()),
                batch_task_id: batch.materialization.task_id.clone(),
                materialization_attempt: batch.materialization.attempt,
                materialization_receipt_sha256_hex: sha(
                    serde_json::to_vec(&batch.materialization).unwrap()
                ),
            },
        }
    }

    #[test]
    fn in_flight_activation_and_clock_skew_follow_only_control_intake() -> Result<()> {
        // Control's activation transaction excluded this fully accepted
        // batch, even though its source clock is ahead. Never infer intake
        // from discovery, source clocks, or a previous receipt-key cursor.
        let captured = batch(vec![receipt("z/shard-0", 99_000, 1)]);
        let captured_pair = admitted(&captured, 0, 1);
        // Discovered before but materialized after activation. Keys sort
        // below the previous cursor and timestamps are older.
        let in_flight = batch(vec![
            receipt("a/shard-0", 10, 2),
            receipt("a/shard-0", 20, 3),
        ]);
        let pair = admitted(&in_flight, 0, 40);
        assert!(pair.accepted_pair.receipt_key < captured_pair.accepted_pair.receipt_key);
        // Only the exact finite selection is taken, not the whole
        // materialization batch or a scan of the prior captured members.
        let frozen = plan_window(
            &scope(),
            std::slice::from_ref(&pair),
            std::slice::from_ref(&in_flight),
        )?;
        assert_eq!(frozen.members.len(), 1);
        assert_eq!(frozen.members[0].intake_seq, 40);
        assert_eq!(frozen.members[0].descriptor.event_start_utc_ns, 10);
        assert_eq!(frozen.members[0].descriptor.event_end_utc_ns, 21);
        assert!(
            frozen.members[0]
                .descriptor
                .logical_path
                .ends_with(&in_flight.upload_set.receipts[0].segment)
        );
        assert_ne!(frozen.members[0].accepted_pair, captured_pair.accepted_pair);
        let late = admitted(&in_flight, 1, 55);
        let expanded = vec![pair.clone(), late.clone()];
        assert!(
            frozen
                .verify(&expanded, std::slice::from_ref(&in_flight))
                .is_err()
        );
        let next = plan_window(&scope(), &[late], std::slice::from_ref(&in_flight))?;
        assert_eq!(next.members[0].intake_seq, 55);
        assert_eq!(
            next.layout.layout_spec_digest,
            frozen.layout.layout_spec_digest
        );
        assert_ne!(
            next.segments.segments[0].segment_digest,
            frozen.segments.segments[0].segment_digest
        );
        let cumulative = plan_window(&scope(), &expanded, &[in_flight])?;
        let old_id = frozen.members[0].descriptor.logical_member_id.clone();
        let additional = cumulative.incremental_segments(std::slice::from_ref(&old_id))?;
        assert_eq!(additional.new_member_count, 1);
        assert_eq!(
            additional.segments[0].ordered_member_ids,
            vec![next.members[0].descriptor.logical_member_id.clone()]
        );
        assert!(
            cumulative
                .incremental_segments(&[old_id.clone(), old_id])
                .is_err()
        );
        assert!(cumulative.incremental_segments(&["absent".into()]).is_err());
        Ok(())
    }

    #[test]
    fn exact_pair_batch_and_frozen_layout_drift_fail_closed() -> Result<()> {
        let batch = batch(vec![
            receipt("p/shard-0", 100, 1),
            receipt("p/shard-0", 200, 2),
        ]);
        let selected = vec![admitted(&batch, 0, 1), admitted(&batch, 1, 2)];
        let frozen = plan_window(&scope(), &selected, std::slice::from_ref(&batch))?;
        assert!(
            frozen
                .verify(&selected, std::slice::from_ref(&batch))
                .is_ok()
        );
        let mut refreshed = selected.clone();
        refreshed[0].expected_claim_revision = 9;
        assert!(
            frozen
                .verify(&refreshed, std::slice::from_ref(&batch))
                .is_ok()
        );
        let mut wrong = selected.clone();
        wrong[0].accepted_pair.materialization_attempt += 1;
        assert!(plan_window(&scope(), &wrong, std::slice::from_ref(&batch)).is_err());
        wrong = selected.clone();
        wrong[0].accepted_pair.receipt_sha256_hex = "0".repeat(64);
        assert!(plan_window(&scope(), &wrong, std::slice::from_ref(&batch)).is_err());
        wrong = selected.clone();
        wrong[1] = wrong[0].clone();
        assert!(plan_window(&scope(), &wrong, std::slice::from_ref(&batch)).is_err());
        assert!(plan_window(&scope(), &selected, &[]).is_err());
        let mut shortened = batch.clone();
        shortened.upload_set.receipts.pop();
        assert!(plan_window(&scope(), &selected, &[shortened]).is_err());
        let mut tampered = frozen.clone();
        tampered.layout.record_root = "f".repeat(64);
        assert!(
            tampered
                .verify(&selected, std::slice::from_ref(&batch))
                .is_err()
        );
        assert!(tampered.incremental_segments(&[]).is_err());
        let mut other = scope();
        other.layout_spec_ref = "hyperliquid-realtime/v2".into();
        assert!(plan_window(&other, &selected, &[batch]).is_err());
        Ok(())
    }

    #[test]
    fn producer_namespace_and_exact_layout_conflicts() -> Result<()> {
        let first = batch(vec![receipt("p/generation-1/shard-0", 100, 1)]);
        let second = batch(vec![receipt("p/generation-2/shard-0", 100, 2)]);
        let selected = vec![admitted(&first, 0, 1), admitted(&second, 0, 2)];
        let plan = plan_window(&scope(), &selected, &[second, first.clone()])?;
        assert_ne!(
            plan.members[0].descriptor.logical_path,
            plan.members[1].descriptor.logical_path
        );
        assert_eq!(
            plan.members[0].receipt.segment,
            plan.members[1].receipt.segment
        );
        let mut conflict = receipt("p/generation-1/shard-0", 100, 3);
        conflict.receipt_key = conflict.receipt_key.replace("/receipts/", "/other/");
        let other = batch(vec![conflict]);
        let error = plan_window(
            &scope(),
            &[admitted(&first, 0, 1), admitted(&other, 0, 2)],
            &[first, other],
        )
        .unwrap_err();
        assert!(error.to_string().contains("raw receipt path conflicts"));
        Ok(())
    }
}
