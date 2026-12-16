//! Fail-closed end-to-end campaign reports.

use crate::{
    DESTINATION_OBJECT_SET_SCHEMA,
    snapshot::{
        SOURCE_MANIFEST_SCHEMA, SOURCE_METADATA_SET_SCHEMA, SOURCE_OBJECT_SET_SCHEMA,
        SOURCE_OBSERVATION_SCHEMA, SourceObservation,
    },
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufRead as _, BufReader};
use std::path::Path;
use thiserror::Error;

/// Verified union of all finite S3-to-R2 worker ledgers.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FleetVerification {
    /// Stable schema discriminator.
    pub schema: String,
    /// Exact worker manifest digest.
    pub manifest_sha256: String,
    /// Worker shard count.
    pub shard_count: u64,
    /// Legacy newest selection; recurring jobs require zero.
    pub newest: u64,
    /// Exact verified objects.
    pub objects: u64,
    /// Exact verified body bytes.
    pub bytes: u64,
    /// Source response bytes read, including adopted destination objects.
    pub source_bytes_read: u64,
    /// Newly uploaded R2 bytes.
    pub destination_bytes_sent: u64,
    /// Canonical encoding used by `object_set_sha256`.
    #[serde(default)]
    pub object_set_schema: String,
    /// Root over destination key, size, and full SHA-256.
    pub object_set_sha256: String,
    /// Count by uploaded, adopted, or raced-existing action.
    pub destination_actions: BTreeMap<String, u64>,
}

/// Complete R2 prefix inventory verification.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct R2SetVerification {
    /// Stable schema discriminator.
    pub schema: String,
    /// Whether every LIST page completed.
    pub listing_complete: bool,
    /// Objects in the dataset-scoped prefix.
    pub objects: u64,
    /// Body bytes in the dataset-scoped prefix.
    pub bytes: u64,
    /// Missing expected keys.
    pub missing_objects: u64,
    /// Unexpected extra keys.
    pub extra_objects: u64,
    /// Expected keys with a different length.
    pub size_mismatches: u64,
}

/// Membership proof for one immutable transfer window inside an append-only
/// R2 dataset prefix.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct R2MembershipVerification {
    /// Stable schema discriminator.
    pub schema: String,
    /// Whether every R2 LIST page completed.
    pub listing_complete: bool,
    /// Objects required by the verified transfer ledger.
    pub expected_objects: u64,
    /// Bytes required by the verified transfer ledger.
    pub expected_bytes: u64,
    /// Objects observed under the listed dataset prefix.
    pub inventory_objects: u64,
    /// Bytes observed under the listed dataset prefix.
    pub inventory_bytes: u64,
    /// Expected objects matching key, size, and ETag/MD5.
    pub matched_objects: u64,
    /// Expected bytes matching key, size, and ETag/MD5.
    pub matched_bytes: u64,
    /// Expected keys missing from the inventory.
    pub missing_objects: u64,
    /// Inventory keys not present in this transfer window.
    pub extra_objects: u64,
    /// Expected keys with a different length.
    pub size_mismatches: u64,
    /// Expected keys with a different R2 `ETag`.
    pub etag_mismatches: u64,
}

#[derive(Deserialize)]
struct ExpectedObject {
    destination_key: String,
    size: Option<u64>,
    destination_size: Option<u64>,
    md5: Option<String>,
    destination_etag: Option<String>,
}

#[derive(Deserialize)]
struct R2InventoryObject {
    key: String,
    size: u64,
    etag: Option<String>,
}

/// Compares a verified destination ledger with one complete R2 LIST snapshot.
///
/// # Errors
///
/// Returns an error for malformed input, duplicate keys, or ambiguous expected
/// sizes. Set differences are represented in the successful report so the
/// campaign gate can explain its rejection.
pub fn verify_r2_set(
    expected_jsonl: &Path,
    actual_jsonl: &Path,
    listing_complete: bool,
) -> Result<R2SetVerification, ReportError> {
    let mut expected = BTreeMap::new();
    for (line, record) in read_jsonl::<ExpectedObject>(expected_jsonl)?
        .into_iter()
        .enumerate()
    {
        if let (Some(size), Some(destination_size)) = (record.size, record.destination_size)
            && size != destination_size
        {
            return Err(ReportError::ConflictingExpectedSize(line + 1));
        }
        let Some(size) = record.size.or(record.destination_size) else {
            return Err(ReportError::MissingExpectedSize(line + 1));
        };
        if expected
            .insert(record.destination_key.clone(), size)
            .is_some()
        {
            return Err(ReportError::DuplicateKey(record.destination_key));
        }
    }
    let mut actual = BTreeMap::new();
    for record in read_jsonl::<R2InventoryObject>(actual_jsonl)? {
        if actual.insert(record.key.clone(), record.size).is_some() {
            return Err(ReportError::DuplicateKey(record.key));
        }
    }
    let missing_objects = expected
        .keys()
        .filter(|key| !actual.contains_key(*key))
        .count();
    let extra_objects = actual
        .keys()
        .filter(|key| !expected.contains_key(*key))
        .count();
    let size_mismatches = expected
        .iter()
        .filter(|(key, size)| actual.get(*key).is_some_and(|actual| actual != *size))
        .count();
    let bytes = actual.values().try_fold(0_u64, |total, size| {
        total
            .checked_add(*size)
            .ok_or(ReportError::ByteCountOverflow)
    })?;
    Ok(R2SetVerification {
        schema: "carrack-r2-set-verification/v1".to_owned(),
        listing_complete,
        objects: u64::try_from(actual.len()).map_err(|_| ReportError::ObjectCountOverflow)?,
        bytes,
        missing_objects: u64::try_from(missing_objects)
            .map_err(|_| ReportError::ObjectCountOverflow)?,
        extra_objects: u64::try_from(extra_objects)
            .map_err(|_| ReportError::ObjectCountOverflow)?,
        size_mismatches: u64::try_from(size_mismatches)
            .map_err(|_| ReportError::ObjectCountOverflow)?,
    })
}

/// Verifies that one immutable ledger is present byte-for-byte in a complete
/// R2 inventory while retaining visibility into objects from older windows.
///
/// # Errors
///
/// Returns an error for malformed input, duplicate keys, missing expected
/// checksums, or aggregate counter overflow. Membership differences are
/// represented in the successful report so callers can persist diagnostics.
pub fn verify_r2_membership(
    expected_jsonl: &Path,
    actual_jsonl: &Path,
    listing_complete: bool,
) -> Result<R2MembershipVerification, ReportError> {
    let mut expected = BTreeMap::new();
    let mut expected_bytes = 0_u64;
    for (line, record) in read_jsonl::<ExpectedObject>(expected_jsonl)?
        .into_iter()
        .enumerate()
    {
        if let (Some(size), Some(destination_size)) = (record.size, record.destination_size)
            && size != destination_size
        {
            return Err(ReportError::ConflictingExpectedSize(line + 1));
        }
        let Some(size) = record.size.or(record.destination_size) else {
            return Err(ReportError::MissingExpectedSize(line + 1));
        };
        let md5 = match (record.md5, record.destination_etag) {
            (Some(md5), Some(etag)) if normalize_etag(&md5) != normalize_etag(&etag) => {
                return Err(ReportError::ConflictingExpectedEtag(line + 1));
            }
            (Some(md5), _) => normalize_etag(&md5),
            (_, Some(etag)) => normalize_etag(&etag),
            (None, None) => return Err(ReportError::MissingExpectedEtag(line + 1)),
        };
        if !is_lower_hex(&md5, 32) {
            return Err(ReportError::InvalidExpectedEtag(line + 1));
        }
        expected_bytes = expected_bytes
            .checked_add(size)
            .ok_or(ReportError::ByteCountOverflow)?;
        if expected
            .insert(record.destination_key.clone(), (size, md5))
            .is_some()
        {
            return Err(ReportError::DuplicateKey(record.destination_key));
        }
    }

    let mut actual = BTreeMap::new();
    let mut inventory_bytes = 0_u64;
    for record in read_jsonl::<R2InventoryObject>(actual_jsonl)? {
        inventory_bytes = inventory_bytes
            .checked_add(record.size)
            .ok_or(ReportError::ByteCountOverflow)?;
        let etag = record
            .etag
            .map_or_else(String::new, |value| normalize_etag(&value));
        if actual
            .insert(record.key.clone(), (record.size, etag))
            .is_some()
        {
            return Err(ReportError::DuplicateKey(record.key));
        }
    }

    let mut matched_objects = 0_u64;
    let mut matched_bytes = 0_u64;
    let mut missing_objects = 0_u64;
    let mut size_mismatches = 0_u64;
    let mut etag_mismatches = 0_u64;
    for (key, (expected_size, expected_etag)) in &expected {
        let Some((actual_size, actual_etag)) = actual.get(key) else {
            missing_objects += 1;
            continue;
        };
        if expected_size != actual_size {
            size_mismatches += 1;
        }
        if expected_etag != actual_etag {
            etag_mismatches += 1;
        }
        if expected_size == actual_size && expected_etag == actual_etag {
            matched_objects += 1;
            matched_bytes = matched_bytes
                .checked_add(*expected_size)
                .ok_or(ReportError::ByteCountOverflow)?;
        }
    }
    let extra_objects = actual
        .keys()
        .filter(|key| !expected.contains_key(*key))
        .count();

    Ok(R2MembershipVerification {
        schema: "carrack-r2-membership-verification/v1".to_owned(),
        listing_complete,
        expected_objects: u64::try_from(expected.len())
            .map_err(|_| ReportError::ObjectCountOverflow)?,
        expected_bytes,
        inventory_objects: u64::try_from(actual.len())
            .map_err(|_| ReportError::ObjectCountOverflow)?,
        inventory_bytes,
        matched_objects,
        matched_bytes,
        missing_objects,
        extra_objects: u64::try_from(extra_objects)
            .map_err(|_| ReportError::ObjectCountOverflow)?,
        size_mismatches,
        etag_mismatches,
    })
}

fn normalize_etag(value: &str) -> String {
    value.trim_matches('"').to_owned()
}

fn is_lower_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn read_jsonl<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Vec<T>, ReportError> {
    BufReader::new(File::open(path)?)
        .lines()
        .enumerate()
        .filter_map(|(index, line)| match line {
            Ok(line) if line.is_empty() => None,
            Ok(line) => {
                Some(
                    serde_json::from_str(&line).map_err(|source| ReportError::InvalidRecord {
                        line: index + 1,
                        source,
                    }),
                )
            }
            Err(error) => Some(Err(ReportError::Io(error))),
        })
        .collect()
}

/// Offline R2 set-verification failures.
#[derive(Debug, Error)]
pub enum ReportError {
    /// Underlying file failure.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// Malformed JSONL input.
    #[error("invalid report record at line {line}: {source}")]
    InvalidRecord {
        /// One-based line number.
        line: usize,
        /// JSON decoder failure.
        source: serde_json::Error,
    },
    /// Repeated object identity.
    #[error("duplicate object key: {0}")]
    DuplicateKey(String),
    /// Expected record omitted both recognized size fields.
    #[error("expected object at line {0} has no size")]
    MissingExpectedSize(usize),
    /// Expected record supplied conflicting recognized size fields.
    #[error("expected object at line {0} has conflicting sizes")]
    ConflictingExpectedSize(usize),
    /// Expected record omitted both recognized `ETag` fields.
    #[error("expected object at line {0} has no ETag or MD5")]
    MissingExpectedEtag(usize),
    /// Expected record supplied conflicting `ETag` fields.
    #[error("expected object at line {0} has conflicting ETags")]
    ConflictingExpectedEtag(usize),
    /// Expected object `ETag` is not a lowercase MD5 digest.
    #[error("expected object at line {0} has an invalid ETag or MD5")]
    InvalidExpectedEtag(usize),
    /// Aggregate size overflowed.
    #[error("R2 inventory byte count overflow")]
    ByteCountOverflow,
    /// Object count overflowed.
    #[error("R2 inventory object count overflow")]
    ObjectCountOverflow,
}

/// Final independently rehashed R2-to-hawk materialization summary.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MaterializerVerification {
    /// Stable schema discriminator.
    pub schema: String,
    /// Materializer run identity.
    pub run_id: String,
    /// Exact local objects.
    pub objects: u64,
    /// Exact local bytes.
    pub bytes: u64,
    /// Canonical encoding used by `object_set_sha256`.
    #[serde(default)]
    pub object_set_schema: String,
    /// Root over destination key, size, and full SHA-256.
    pub object_set_sha256: String,
    /// Complete run duration.
    pub duration_ms: u64,
    /// Final verified throughput.
    pub verified_mib_per_second: f64,
    /// Bytes fetched and verified from R2 during this invocation.
    pub network_verified_bytes: u64,
    /// Network phase duration.
    pub transfer_duration_ms: u64,
    /// Network-phase verified throughput.
    pub transfer_verified_mib_per_second: f64,
}

/// Cost evidence for one campaign.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CostEvidence {
    /// Stable schema discriminator.
    pub schema: String,
    /// Evidence observation timestamp.
    pub observed_at: String,
    /// Whether upstream billing still marks the result estimated.
    pub estimated: bool,
    /// Lightsail compute cost.
    pub aws_compute_usd: f64,
    /// AWS data-transfer cost.
    pub aws_transfer_usd: f64,
    /// Specifically identified expensive egress or allowance-overage cost.
    pub expensive_egress_usd: f64,
    /// Estimated R2 operations cost.
    pub r2_operations_usd: f64,
    /// Estimated R2 storage cost attributable to the campaign.
    pub r2_storage_usd: f64,
    /// Hard approved campaign ceiling.
    pub maximum_total_usd: f64,
}

impl CostEvidence {
    /// Adds all represented campaign costs.
    #[must_use]
    pub fn total_usd(&self) -> f64 {
        self.aws_compute_usd + self.aws_transfer_usd + self.r2_operations_usd + self.r2_storage_usd
    }
}

/// Acceptance state for a completed data-plane run.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CampaignState {
    /// Correctness and current cost gates pass, but billing is still estimated.
    Provisional,
    /// Correctness and final cost evidence pass.
    Committed,
    /// At least one fail-closed gate failed.
    Rejected,
}

/// Machine-readable report suitable for the Git catalog.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CampaignReport {
    /// Stable schema discriminator.
    pub schema: String,
    /// Campaign identity.
    pub campaign_id: String,
    /// Dataset identity.
    pub dataset: String,
    /// Report generation time.
    pub generated_at: String,
    /// Result state.
    pub state: CampaignState,
    /// Every failed or provisional gate.
    pub reasons: Vec<String>,
    /// Source observation.
    pub source: SourceObservation,
    /// S3-to-R2 verification.
    pub s3_to_r2: FleetVerification,
    /// Exact R2 set verification.
    pub r2_set: R2SetVerification,
    /// R2-to-hawk verification.
    pub r2_to_hawk: MaterializerVerification,
    /// Cost evidence.
    pub cost: CostEvidence,
}

/// Builds a fail-closed end-to-end campaign report.
#[must_use]
pub fn build_campaign_report(
    campaign_id: String,
    generated_at: String,
    source: SourceObservation,
    s3_to_r2: FleetVerification,
    r2_set: R2SetVerification,
    r2_to_hawk: MaterializerVerification,
    cost: CostEvidence,
) -> CampaignReport {
    let mut reasons = Vec::new();
    if source.schema != SOURCE_OBSERVATION_SCHEMA || !source.listing_complete {
        reasons.push("source listing is not a complete canonical observation".to_owned());
    }
    if source.manifest_schema != SOURCE_MANIFEST_SCHEMA
        || source.object_set_schema != SOURCE_OBJECT_SET_SCHEMA
        || source.metadata_schema != SOURCE_METADATA_SET_SCHEMA
    {
        reasons.push("source snapshot encoding schema is unsupported".to_owned());
    }
    if !matches!(
        s3_to_r2.schema.as_str(),
        "carrack-fleet-ledger-verification/v1" | "carrack-fleet-ledger-verification/v2"
    ) {
        reasons.push("S3-to-R2 fleet verification schema is unsupported".to_owned());
    }
    if r2_set.schema != "carrack-r2-set-verification/v1" || !r2_set.listing_complete {
        reasons.push("R2 listing is incomplete".to_owned());
    }
    if r2_to_hawk.schema != "carrack-r2-materializer-summary/v1" {
        reasons.push("R2-to-hawk verification schema is unsupported".to_owned());
    }
    if cost.schema != "carrack-transfer-cost-evidence/v1" {
        reasons.push("cost evidence schema is unsupported".to_owned());
    }
    if source.objects != s3_to_r2.objects || source.bytes != s3_to_r2.bytes {
        reasons.push("source snapshot and S3-to-R2 ledger totals differ".to_owned());
    }
    if source.canonical_manifest_sha256 != s3_to_r2.manifest_sha256 {
        reasons.push("source snapshot and S3-to-R2 manifest digests differ".to_owned());
    }
    if s3_to_r2.objects != r2_set.objects || s3_to_r2.bytes != r2_set.bytes {
        reasons.push("S3-to-R2 ledger and R2 prefix totals differ".to_owned());
    }
    if r2_set.missing_objects != 0 || r2_set.extra_objects != 0 || r2_set.size_mismatches != 0 {
        reasons.push("R2 prefix is not the exact expected object set".to_owned());
    }
    if s3_to_r2.objects != r2_to_hawk.objects || s3_to_r2.bytes != r2_to_hawk.bytes {
        reasons.push("R2 ledger and hawk tree totals differ".to_owned());
    }
    if s3_to_r2.object_set_schema != DESTINATION_OBJECT_SET_SCHEMA
        || r2_to_hawk.object_set_schema != DESTINATION_OBJECT_SET_SCHEMA
    {
        reasons.push("destination object-set root schema is unsupported".to_owned());
    }
    if s3_to_r2.object_set_sha256 != r2_to_hawk.object_set_sha256 {
        reasons.push("S3-to-R2 and R2-to-hawk object-set roots differ".to_owned());
    }
    if cost.expensive_egress_usd != 0.0 {
        reasons.push("expensive egress cost is non-zero".to_owned());
    }
    if cost.aws_transfer_usd != 0.0 {
        reasons.push("AWS transfer cost is non-zero".to_owned());
    }
    if [
        cost.aws_compute_usd,
        cost.aws_transfer_usd,
        cost.expensive_egress_usd,
        cost.r2_operations_usd,
        cost.r2_storage_usd,
        cost.maximum_total_usd,
    ]
    .into_iter()
    .any(|value| !value.is_finite() || value < 0.0)
        || !cost.total_usd().is_finite()
        || !cost.maximum_total_usd.is_finite()
        || cost.total_usd() > cost.maximum_total_usd
    {
        reasons.push("campaign cost exceeds or cannot prove the approved ceiling".to_owned());
    }
    let state = if reasons.is_empty() {
        if cost.estimated {
            reasons.push("billing evidence remains estimated".to_owned());
            CampaignState::Provisional
        } else {
            CampaignState::Committed
        }
    } else {
        CampaignState::Rejected
    };
    CampaignReport {
        schema: "carrack-raw-sync-campaign-report/v1".to_owned(),
        campaign_id,
        dataset: source.dataset.clone(),
        generated_at,
        state,
        reasons,
        source,
        s3_to_r2,
        r2_set,
        r2_to_hawk,
        cost,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CampaignState, CostEvidence, FleetVerification, MaterializerVerification,
        R2SetVerification, build_campaign_report, verify_r2_membership, verify_r2_set,
    };
    use crate::DESTINATION_OBJECT_SET_SCHEMA;
    use crate::snapshot::{
        SOURCE_MANIFEST_SCHEMA, SOURCE_METADATA_SET_SCHEMA, SOURCE_OBJECT_SET_SCHEMA,
        SOURCE_OBSERVATION_SCHEMA, SourceObservation,
    };

    fn inputs() -> (
        SourceObservation,
        FleetVerification,
        R2SetVerification,
        MaterializerVerification,
        CostEvidence,
    ) {
        let root = "a".repeat(64);
        (
            SourceObservation {
                schema: SOURCE_OBSERVATION_SCHEMA.to_owned(),
                dataset: "dataset".to_owned(),
                observed_at: "now".to_owned(),
                bucket: "bucket".to_owned(),
                prefix: "prefix".to_owned(),
                listing_complete: true,
                list_requests: 1,
                objects: 2,
                bytes: 3,
                manifest_schema: SOURCE_MANIFEST_SCHEMA.to_owned(),
                canonical_manifest_sha256: "b".repeat(64),
                object_set_schema: SOURCE_OBJECT_SET_SCHEMA.to_owned(),
                object_set_sha256: "c".repeat(64),
                metadata_schema: SOURCE_METADATA_SET_SCHEMA.to_owned(),
                metadata_sha256: "d".repeat(64),
            },
            FleetVerification {
                schema: "carrack-fleet-ledger-verification/v1".to_owned(),
                manifest_sha256: "b".repeat(64),
                shard_count: 1,
                newest: 0,
                objects: 2,
                bytes: 3,
                source_bytes_read: 3,
                destination_bytes_sent: 3,
                object_set_schema: DESTINATION_OBJECT_SET_SCHEMA.to_owned(),
                object_set_sha256: root.clone(),
                destination_actions: [("uploaded".to_owned(), 2)].into(),
            },
            R2SetVerification {
                schema: "carrack-r2-set-verification/v1".to_owned(),
                listing_complete: true,
                objects: 2,
                bytes: 3,
                missing_objects: 0,
                extra_objects: 0,
                size_mismatches: 0,
            },
            MaterializerVerification {
                schema: "carrack-r2-materializer-summary/v1".to_owned(),
                run_id: "run".to_owned(),
                objects: 2,
                bytes: 3,
                object_set_schema: DESTINATION_OBJECT_SET_SCHEMA.to_owned(),
                object_set_sha256: root,
                duration_ms: 1,
                verified_mib_per_second: 1.0,
                network_verified_bytes: 3,
                transfer_duration_ms: 1,
                transfer_verified_mib_per_second: 1.0,
            },
            CostEvidence {
                schema: "carrack-transfer-cost-evidence/v1".to_owned(),
                observed_at: "now".to_owned(),
                estimated: false,
                aws_compute_usd: 1.0,
                aws_transfer_usd: 0.0,
                expensive_egress_usd: 0.0,
                r2_operations_usd: 0.1,
                r2_storage_usd: 0.1,
                maximum_total_usd: 5.0,
            },
        )
    }

    #[test]
    fn commits_only_exact_final_evidence() {
        let (source, fleet, r2, hawk, cost) = inputs();
        let report = build_campaign_report(
            "campaign".to_owned(),
            "now".to_owned(),
            source,
            fleet,
            r2,
            hawk,
            cost,
        );
        assert_eq!(report.state, CampaignState::Committed);
        assert!(report.reasons.is_empty());
    }

    #[test]
    fn accepts_exact_fleet_verification_v2() {
        let (source, mut fleet, r2, hawk, cost) = inputs();
        fleet.schema = "carrack-fleet-ledger-verification/v2".to_owned();
        let report = build_campaign_report(
            "campaign".to_owned(),
            "now".to_owned(),
            source,
            fleet,
            r2,
            hawk,
            cost,
        );
        assert_eq!(report.state, CampaignState::Committed);
        assert!(report.reasons.is_empty());
    }

    #[test]
    fn rejects_untyped_object_set_roots_even_when_digests_match() {
        let (source, mut fleet, r2, hawk, cost) = inputs();
        fleet.object_set_schema.clear();
        let report = build_campaign_report(
            "campaign".to_owned(),
            "now".to_owned(),
            source,
            fleet,
            r2,
            hawk,
            cost,
        );
        assert_eq!(report.state, CampaignState::Rejected);
        assert_eq!(
            report.reasons,
            ["destination object-set root schema is unsupported"]
        );
    }

    #[test]
    fn rejects_untyped_source_snapshot_roots() {
        let (mut source, fleet, r2, hawk, cost) = inputs();
        source.object_set_schema.clear();
        let report = build_campaign_report(
            "campaign".to_owned(),
            "now".to_owned(),
            source,
            fleet,
            r2,
            hawk,
            cost,
        );
        assert_eq!(report.state, CampaignState::Rejected);
        assert_eq!(
            report.reasons,
            ["source snapshot encoding schema is unsupported"]
        );
    }

    #[test]
    fn rejects_root_mismatch_and_expensive_egress() {
        let (source, fleet, r2, mut hawk, mut cost) = inputs();
        hawk.object_set_sha256 = "f".repeat(64);
        cost.expensive_egress_usd = 0.01;
        let report = build_campaign_report(
            "campaign".to_owned(),
            "now".to_owned(),
            source,
            fleet,
            r2,
            hawk,
            cost,
        );
        assert_eq!(report.state, CampaignState::Rejected);
        assert_eq!(report.reasons.len(), 2);
    }

    #[test]
    fn estimated_billing_is_provisional() {
        let (source, fleet, r2, hawk, mut cost) = inputs();
        cost.estimated = true;
        let report = build_campaign_report(
            "campaign".to_owned(),
            "now".to_owned(),
            source,
            fleet,
            r2,
            hawk,
            cost,
        );
        assert_eq!(report.state, CampaignState::Provisional);
    }

    #[test]
    fn r2_set_verifier_reports_exact_differences() {
        let directory = tempfile::tempdir().expect("tempdir");
        let expected = directory.path().join("expected.jsonl");
        let actual = directory.path().join("actual.jsonl");
        std::fs::write(
            &expected,
            "{\"destination_key\":\"prefix/a\",\"size\":3}\n{\"destination_key\":\"prefix/b\",\"destination_size\":4}\n",
        )
        .expect("expected");
        std::fs::write(
            &actual,
            "{\"key\":\"prefix/a\",\"size\":5}\n{\"key\":\"prefix/c\",\"size\":7}\n",
        )
        .expect("actual");
        let report = verify_r2_set(&expected, &actual, true).expect("report");
        assert_eq!(report.objects, 2);
        assert_eq!(report.bytes, 12);
        assert_eq!(report.missing_objects, 1);
        assert_eq!(report.extra_objects, 1);
        assert_eq!(report.size_mismatches, 1);
    }

    #[test]
    fn r2_membership_verifier_checks_etags_and_retains_extras() {
        let directory = tempfile::tempdir().expect("tempdir");
        let expected = directory.path().join("expected.jsonl");
        let actual = directory.path().join("actual.jsonl");
        std::fs::write(
            &expected,
            concat!(
                "{\"destination_key\":\"prefix/a\",\"size\":3,\"md5\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}\n",
                "{\"destination_key\":\"prefix/b\",\"size\":4,\"destination_etag\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"}\n"
            ),
        )
        .expect("expected");
        std::fs::write(
            &actual,
            concat!(
                "{\"key\":\"prefix/a\",\"size\":3,\"etag\":\"\\\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\\\"\"}\n",
                "{\"key\":\"prefix/b\",\"size\":4,\"etag\":\"cccccccccccccccccccccccccccccccc\"}\n",
                "{\"key\":\"prefix/old\",\"size\":5,\"etag\":\"dddddddddddddddddddddddddddddddd\"}\n"
            ),
        )
        .expect("actual");
        let report = verify_r2_membership(&expected, &actual, true).expect("report");
        assert_eq!(report.expected_objects, 2);
        assert_eq!(report.inventory_objects, 3);
        assert_eq!(report.matched_objects, 1);
        assert_eq!(report.matched_bytes, 3);
        assert_eq!(report.extra_objects, 1);
        assert_eq!(report.etag_mismatches, 1);
    }
}
