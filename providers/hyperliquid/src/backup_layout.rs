//! Data-specific backup layout registration for accepted Hyperliquid artifacts.

use carrack_backup_layout::{
    AccessShape, AccessTimeMode, AnnotationField, AnnotationValue, FieldRef, KeyTerm,
    LAYOUT_SCHEMA, LateMemberPolicy, LayoutError, LayoutPlan, LayoutRegistry, LayoutSpec,
    MemberDescriptor, ScalarType, ScalarValue, StandaloneHint, Transform, evaluate_layout,
    logical_member_id,
};
use carrack_core::generation::{
    GenerationArtifact, GenerationManifest, LEGACY_MANIFEST_SCHEMA_V1, MANIFEST_SCHEMA,
};
use chrono::{DateTime, NaiveDate};
use std::collections::BTreeMap;
use std::path::Path;
use thiserror::Error;

/// Stable annotation field for one order-book market name.
pub const MARKET_FIELD_ID: u16 = 1;
/// Stable annotation field for the DEX owning one order-book market.
pub const DEX_FIELD_ID: u16 = 2;

const PROVIDER_ID: &str = "hyperliquid";

const DAILY_LAYOUTS: [(&str, &str, StandaloneHint); 7] = [
    (
        "hyperliquid_asset_contexts",
        "hyperliquid-official-asset-ctxs/v1",
        StandaloneHint::None,
    ),
    (
        "hyperliquid_perp_fills_all",
        "hydromancer-hyperliquid-perp-fills/v1",
        StandaloneHint::PreferNative,
    ),
    (
        "hyperliquid_perp_fills_all",
        "hydromancer-hyperliquid-perp-fills/v2",
        StandaloneHint::PreferNative,
    ),
    (
        "hyperliquid_perp_candles_1s",
        "hydromancer-hyperliquid-perp-candles-1s/v1",
        StandaloneHint::PreferNative,
    ),
    (
        "hyperliquid_spot_fills_all",
        "hydromancer-hyperliquid-spot-fills/v1",
        StandaloneHint::PreferNative,
    ),
    (
        "hyperliquid_global_fills_raw",
        "hydromancer-hyperliquid-global-fills-raw/v1",
        StandaloneHint::PreferNative,
    ),
    (
        "hyperliquid_global_candles_1s",
        "hydromancer-hyperliquid-global-candles-1s/v1",
        StandaloneHint::PreferNative,
    ),
];

const OFFICIAL_L2BOOK_DATASET: &str = "hyperliquid_official_l2book_hourly";
const OFFICIAL_L2BOOK_SCHEMA: &str = "hyperliquid-official-l2book-hourly-lz4/v1";

const ORDERBOOK_LAYOUTS: [(&str, &str); 4] = [
    (
        "hyperliquid_perp_orderbook_1m",
        "hydromancer-hyperliquid-perp-orderbook-1m/v1",
    ),
    (
        "hyperliquid_spot_orderbook_1m",
        "hydromancer-hyperliquid-spot-orderbook-1m/v1",
    ),
    (
        "hyperliquid_all_dex_perp_orderbook_1m",
        "hydromancer-hyperliquid-perp-orderbook-1m/v1",
    ),
    (OFFICIAL_L2BOOK_DATASET, OFFICIAL_L2BOOK_SCHEMA),
];

/// Failure to classify accepted Hyperliquid generation artifacts.
#[derive(Debug, Error)]
pub enum HyperliquidLayoutError {
    /// The common layout contract rejected a specification or member.
    #[error(transparent)]
    Layout(#[from] LayoutError),
    /// The generation manifest belongs to another provider.
    #[error("generation provider must be hyperliquid, got {0:?}")]
    WrongProvider(String),
    /// The generation manifest is not internally complete and byte-accounted.
    #[error("invalid generation manifest: {0}")]
    InvalidManifest(String),
    /// An event timestamp is not a representable RFC 3339 UTC instant.
    #[error("artifact {path:?} has invalid {field}: {reason}")]
    InvalidTimestamp {
        /// Artifact path carrying the bad timestamp.
        path: String,
        /// Timestamp field name.
        field: &'static str,
        /// Parser or range failure.
        reason: String,
    },
    /// Provider path metadata cannot produce required file-level annotations.
    #[error("artifact {path:?} has invalid order-book path: {reason}")]
    InvalidOrderbookPath {
        /// Artifact path being annotated.
        path: String,
        /// Provider-owned path-contract violation.
        reason: String,
    },
}

/// One exact provider-classified member group before common index construction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvaluatedGenerationLayout {
    /// Frozen common layout plan.
    pub plan: LayoutPlan,
    /// Exact byte-pinned descriptors bound by the plan's member root.
    pub members: Vec<MemberDescriptor>,
}

/// Returns the complete statically compiled Hyperliquid layout registry.
///
/// # Errors
///
/// Returns an error if a compiled specification violates the common contract.
pub fn layout_registry() -> Result<LayoutRegistry, LayoutError> {
    LayoutRegistry::new(layout_specs())
}

/// Returns every exact Hyperliquid dataset and source-schema layout.
#[must_use]
pub fn layout_specs() -> Vec<LayoutSpec> {
    DAILY_LAYOUTS
        .iter()
        .map(|(dataset_id, source_schema_id, standalone_hint)| {
            daily_layout(dataset_id, source_schema_id, standalone_hint.clone())
        })
        .chain(
            ORDERBOOK_LAYOUTS
                .iter()
                .map(|(dataset_id, source_schema_id)| {
                    orderbook_layout(dataset_id, source_schema_id)
                }),
        )
        .collect()
}

/// Evaluates every exact dataset/schema group in one Hyperliquid generation.
///
/// # Errors
///
/// Returns an error for another provider, an unregistered exact schema,
/// malformed timestamps or order-book paths, or common layout failure.
pub fn evaluate_generation_layouts(
    manifest: &GenerationManifest,
) -> Result<Vec<LayoutPlan>, HyperliquidLayoutError> {
    evaluate_generation_layout_groups(manifest)
        .map(|groups| groups.into_iter().map(|group| group.plan).collect())
}

/// Evaluates every layout and retains its exact byte-pinned descriptors.
///
/// This provider boundary emits only semantic classification. The caller may
/// pass the groups to a source-neutral index builder, but this function cannot
/// choose a destination, construct packs, or access backup credentials.
///
/// # Errors
///
/// Returns an error for another provider, an unregistered exact schema,
/// malformed timestamps or order-book paths, or common layout failure.
pub fn evaluate_generation_layout_groups(
    manifest: &GenerationManifest,
) -> Result<Vec<EvaluatedGenerationLayout>, HyperliquidLayoutError> {
    validate_manifest(manifest)?;
    if manifest.provider != PROVIDER_ID {
        return Err(HyperliquidLayoutError::WrongProvider(
            manifest.provider.clone(),
        ));
    }
    let registry = layout_registry()?;
    let mut members_by_layout: BTreeMap<(String, String), Vec<MemberDescriptor>> = BTreeMap::new();
    for artifact in &manifest.artifacts {
        let member = describe_artifact(artifact)?;
        members_by_layout
            .entry((artifact.dataset.clone(), artifact.schema_id.clone()))
            .or_default()
            .push(member);
    }

    members_by_layout
        .into_iter()
        .map(|((dataset_id, source_schema_id), members)| {
            let spec = registry.resolve(PROVIDER_ID, &dataset_id, &source_schema_id)?;
            let plan = evaluate_layout(spec, &members)?;
            Ok(EvaluatedGenerationLayout { plan, members })
        })
        .collect()
}

fn validate_manifest(manifest: &GenerationManifest) -> Result<(), HyperliquidLayoutError> {
    if manifest.schema != MANIFEST_SCHEMA && manifest.schema != LEGACY_MANIFEST_SCHEMA_V1 {
        return Err(HyperliquidLayoutError::InvalidManifest(format!(
            "unsupported schema {:?}; expected {MANIFEST_SCHEMA:?} or immutable legacy {LEGACY_MANIFEST_SCHEMA_V1:?}",
            manifest.schema
        )));
    }
    if manifest.artifacts.is_empty() {
        return Err(HyperliquidLayoutError::InvalidManifest(
            "artifact membership must not be empty".to_owned(),
        ));
    }
    if manifest.verification.digest_algorithm != "sha256" {
        return Err(HyperliquidLayoutError::InvalidManifest(
            "verification digest_algorithm must be sha256".to_owned(),
        ));
    }
    let artifact_count = u64::try_from(manifest.artifacts.len()).map_err(|error| {
        HyperliquidLayoutError::InvalidManifest(format!(
            "artifact count cannot be represented: {error}"
        ))
    })?;
    let total_bytes = manifest
        .artifacts
        .iter()
        .try_fold(0_u64, |total, artifact| {
            total.checked_add(artifact.bytes).ok_or_else(|| {
                HyperliquidLayoutError::InvalidManifest("artifact byte total overflow".to_owned())
            })
        })?;
    if manifest.verification.artifact_count != artifact_count
        || manifest.verification.total_bytes != total_bytes
    {
        return Err(HyperliquidLayoutError::InvalidManifest(
            "verification totals do not match exact artifact membership".to_owned(),
        ));
    }
    Ok(())
}

/// Converts one byte-pinned generation artifact into a common layout member.
///
/// File bodies are never read. The provider parses only its own portable path
/// contract when an order-book layout requires DEX and market annotations.
///
/// # Errors
///
/// Returns an error for invalid timestamps, a malformed provider path, or
/// canonical member-ID encoding failure.
pub fn describe_artifact(
    artifact: &GenerationArtifact,
) -> Result<MemberDescriptor, HyperliquidLayoutError> {
    let event_start_utc_ns = parse_timestamp(artifact, "event_start", &artifact.event_start)?;
    let event_end_utc_ns = parse_timestamp(artifact, "event_end", &artifact.event_end)?;
    let annotations = if is_orderbook_dataset(&artifact.dataset) {
        orderbook_annotations(artifact, event_start_utc_ns, event_end_utc_ns)?
    } else {
        Vec::new()
    };
    let logical_member_id = logical_member_id(
        PROVIDER_ID,
        &artifact.dataset,
        &artifact.relative_path,
        &artifact.sha256,
    )?;
    Ok(MemberDescriptor {
        provider_id: PROVIDER_ID.to_owned(),
        logical_member_id,
        logical_path: artifact.relative_path.clone(),
        source_dataset_id: artifact.dataset.clone(),
        physical_format: artifact.format.clone(),
        provider_schema_id: artifact.schema_id.clone(),
        event_start_utc_ns,
        event_end_utc_ns,
        bytes: artifact.bytes,
        sha256: artifact.sha256.clone(),
        source_identity: format!(
            "hyperliquid:{}@sha256:{}",
            artifact.relative_path, artifact.sha256
        ),
        annotations,
    })
}

// A raw stream's registered dataset ID is provided by Control rather than a
// static derived-generation registry entry. Sort by assigned intake, not
// source clocks; the original source interval remains an access key.
pub(super) fn realtime_layout(dataset_id: &str) -> LayoutSpec {
    use crate::realtime_backup_layout::{INTAKE_FIELD, LAYOUT_REF, RAW_SCHEMA, STREAM_FIELD};
    let stream = FieldRef::Annotation {
        field_id: STREAM_FIELD,
    };
    let intake = FieldRef::Annotation {
        field_id: INTAKE_FIELD,
    };
    let partition = vec![
        identity(FieldRef::SourceDatasetId),
        identity(stream.clone()),
    ];
    LayoutSpec {
        schema: LAYOUT_SCHEMA.to_owned(),
        provider_id: PROVIDER_ID.to_owned(),
        dataset_id: dataset_id.to_owned(),
        source_schema_id: RAW_SCHEMA.to_owned(),
        layout_revision: LAYOUT_REF.to_owned(),
        annotation_fields: vec![
            AnnotationField {
                field_id: STREAM_FIELD,
                name: "stream".into(),
                scalar_type: ScalarType::Utf8,
                required: true,
            },
            AnnotationField {
                field_id: INTAKE_FIELD,
                name: "intake_sequence".into(),
                scalar_type: ScalarType::UnsignedInteger,
                required: true,
            },
        ],
        index_partition: partition.clone(),
        usage_batch: partition.clone(),
        pack_affinity: vec![
            identity(FieldRef::ProviderId),
            identity(FieldRef::SourceDatasetId),
            identity(FieldRef::ProviderSchemaId),
            identity(stream),
        ],
        batch_sort: vec![
            identity(intake),
            identity(FieldRef::LogicalPath),
            identity(FieldRef::LogicalMemberId),
        ],
        forbidden_co_location: common_forbidden_boundaries(),
        access_shapes: vec![AccessShape {
            name: "time_major".into(),
            exact_match: partition,
            time_mode: AccessTimeMode::EventIntervalOverlap,
        }],
        standalone_hint: StandaloneHint::None,
        late_members: LateMemberPolicy::NewImmutableSegment,
    }
}

fn daily_layout(
    dataset_id: &str,
    source_schema_id: &str,
    standalone_hint: StandaloneHint,
) -> LayoutSpec {
    LayoutSpec {
        schema: LAYOUT_SCHEMA.to_owned(),
        provider_id: PROVIDER_ID.to_owned(),
        dataset_id: dataset_id.to_owned(),
        source_schema_id: source_schema_id.to_owned(),
        layout_revision: revision(dataset_id, source_schema_id),
        annotation_fields: Vec::new(),
        index_partition: vec![identity(FieldRef::SourceDatasetId), utc_day()],
        usage_batch: vec![identity(FieldRef::SourceDatasetId), utc_day()],
        pack_affinity: common_pack_affinity(),
        batch_sort: common_batch_sort(),
        forbidden_co_location: common_forbidden_boundaries(),
        access_shapes: vec![AccessShape {
            name: "time_major".to_owned(),
            exact_match: vec![identity(FieldRef::SourceDatasetId)],
            time_mode: AccessTimeMode::EventIntervalOverlap,
        }],
        standalone_hint,
        late_members: LateMemberPolicy::NewImmutableSegment,
    }
}

fn orderbook_layout(dataset_id: &str, source_schema_id: &str) -> LayoutSpec {
    let dex = FieldRef::Annotation {
        field_id: DEX_FIELD_ID,
    };
    let market = FieldRef::Annotation {
        field_id: MARKET_FIELD_ID,
    };
    LayoutSpec {
        schema: LAYOUT_SCHEMA.to_owned(),
        provider_id: PROVIDER_ID.to_owned(),
        dataset_id: dataset_id.to_owned(),
        source_schema_id: source_schema_id.to_owned(),
        layout_revision: revision(dataset_id, source_schema_id),
        annotation_fields: vec![
            AnnotationField {
                field_id: MARKET_FIELD_ID,
                name: "market".to_owned(),
                scalar_type: ScalarType::Utf8,
                required: true,
            },
            AnnotationField {
                field_id: DEX_FIELD_ID,
                name: "dex".to_owned(),
                scalar_type: ScalarType::Utf8,
                required: true,
            },
        ],
        index_partition: vec![
            identity(FieldRef::SourceDatasetId),
            identity(dex.clone()),
            identity(market.clone()),
            utc_day(),
        ],
        usage_batch: vec![
            identity(FieldRef::SourceDatasetId),
            identity(dex.clone()),
            identity(market.clone()),
            utc_day(),
        ],
        pack_affinity: common_pack_affinity(),
        batch_sort: vec![
            identity(dex.clone()),
            identity(market.clone()),
            identity(FieldRef::EventStartUtcNs),
            identity(FieldRef::LogicalPath),
            identity(FieldRef::LogicalMemberId),
        ],
        forbidden_co_location: common_forbidden_boundaries(),
        access_shapes: vec![
            AccessShape {
                name: "time_major".to_owned(),
                exact_match: vec![identity(FieldRef::SourceDatasetId)],
                time_mode: AccessTimeMode::EventIntervalOverlap,
            },
            AccessShape {
                name: "entity_major".to_owned(),
                exact_match: vec![
                    identity(FieldRef::SourceDatasetId),
                    identity(dex),
                    identity(market),
                ],
                time_mode: AccessTimeMode::EventIntervalOverlap,
            },
        ],
        standalone_hint: StandaloneHint::None,
        late_members: LateMemberPolicy::NewImmutableSegment,
    }
}

fn common_pack_affinity() -> Vec<KeyTerm> {
    vec![
        identity(FieldRef::ProviderId),
        identity(FieldRef::SourceDatasetId),
        identity(FieldRef::ProviderSchemaId),
        utc_day(),
    ]
}

fn common_batch_sort() -> Vec<KeyTerm> {
    vec![
        identity(FieldRef::EventStartUtcNs),
        identity(FieldRef::LogicalPath),
        identity(FieldRef::LogicalMemberId),
    ]
}

fn common_forbidden_boundaries() -> Vec<FieldRef> {
    vec![
        FieldRef::ProviderId,
        FieldRef::SourceDatasetId,
        FieldRef::ProviderSchemaId,
    ]
}

fn identity(field: FieldRef) -> KeyTerm {
    KeyTerm {
        field,
        transform: Transform::Identity,
    }
}

fn utc_day() -> KeyTerm {
    KeyTerm {
        field: FieldRef::EventStartUtcNs,
        transform: Transform::UtcDay,
    }
}

fn revision(dataset_id: &str, source_schema_id: &str) -> String {
    format!("hyperliquid/{dataset_id}/{source_schema_id}/layout-v2")
}

fn is_orderbook_dataset(dataset: &str) -> bool {
    ORDERBOOK_LAYOUTS
        .iter()
        .any(|(registered, _)| *registered == dataset)
}

fn parse_timestamp(
    artifact: &GenerationArtifact,
    field: &'static str,
    value: &str,
) -> Result<i64, HyperliquidLayoutError> {
    DateTime::parse_from_rfc3339(value)
        .map_err(|error| HyperliquidLayoutError::InvalidTimestamp {
            path: artifact.relative_path.clone(),
            field,
            reason: error.to_string(),
        })?
        .timestamp_nanos_opt()
        .ok_or_else(|| HyperliquidLayoutError::InvalidTimestamp {
            path: artifact.relative_path.clone(),
            field,
            reason: "timestamp is outside signed nanosecond range".to_owned(),
        })
}

fn orderbook_annotations(
    artifact: &GenerationArtifact,
    event_start_utc_ns: i64,
    event_end_utc_ns: i64,
) -> Result<Vec<AnnotationValue>, HyperliquidLayoutError> {
    if artifact.dataset == OFFICIAL_L2BOOK_DATASET {
        official_l2book_annotations(artifact, event_start_utc_ns, event_end_utc_ns)
    } else {
        hydromancer_orderbook_annotations(&artifact.relative_path)
    }
}

fn hydromancer_orderbook_annotations(
    path: &str,
) -> Result<Vec<AnnotationValue>, HyperliquidLayoutError> {
    let logical_path = Path::new(path);
    let components: Vec<&str> = logical_path
        .components()
        .map(|component| component.as_os_str().to_str())
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| invalid_orderbook_path(path, "path is not UTF-8"))?;
    let dex_index = components
        .iter()
        .position(|component| *component == "by_dex")
        .ok_or_else(|| invalid_orderbook_path(path, "missing by_dex component"))?;
    let dex = components
        .get(dex_index + 1)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| invalid_orderbook_path(path, "missing DEX component"))?;
    if components.get(dex_index + 2) != Some(&"orderbook") {
        return Err(invalid_orderbook_path(
            path,
            "DEX component is not followed by orderbook",
        ));
    }
    let market = logical_path
        .file_stem()
        .and_then(|value| value.to_str())
        .filter(|value| !value.is_empty())
        .ok_or_else(|| invalid_orderbook_path(path, "missing market filename"))?;
    if logical_path.extension().and_then(|value| value.to_str()) != Some("parquet") {
        return Err(invalid_orderbook_path(
            path,
            "member is not a .parquet file",
        ));
    }
    Ok(vec![
        AnnotationValue {
            field_id: MARKET_FIELD_ID,
            value: ScalarValue::Utf8(market.to_owned()),
        },
        AnnotationValue {
            field_id: DEX_FIELD_ID,
            value: ScalarValue::Utf8((*dex).to_owned()),
        },
    ])
}

fn official_l2book_annotations(
    artifact: &GenerationArtifact,
    event_start_utc_ns: i64,
    event_end_utc_ns: i64,
) -> Result<Vec<AnnotationValue>, HyperliquidLayoutError> {
    let path = artifact.relative_path.as_str();
    let logical_path = Path::new(path);
    let components = logical_path
        .components()
        .map(|component| component.as_os_str().to_str())
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| invalid_orderbook_path(path, "path is not UTF-8"))?;
    let [
        "hyperliquid-archive",
        "market_data",
        date,
        hour,
        "l2Book",
        _,
    ] = components.as_slice()
    else {
        return Err(invalid_orderbook_path(
            path,
            "expected hyperliquid-archive/market_data/YYYYMMDD/HH/l2Book/market.lz4",
        ));
    };
    if date.len() != 8 || !date.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid_orderbook_path(path, "date is not YYYYMMDD"));
    }
    if hour.len() != 2 || !hour.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid_orderbook_path(
            path,
            "hour is not two decimal digits",
        ));
    }
    let date = NaiveDate::parse_from_str(date, "%Y%m%d")
        .map_err(|_| invalid_orderbook_path(path, "date is not a valid UTC day"))?;
    let hour = hour
        .parse::<u32>()
        .ok()
        .filter(|value| *value < 24)
        .ok_or_else(|| invalid_orderbook_path(path, "hour is outside 00 through 23"))?;
    let expected_start = date
        .and_hms_opt(hour, 0, 0)
        .and_then(|value| value.and_utc().timestamp_nanos_opt())
        .ok_or_else(|| invalid_orderbook_path(path, "hour is outside timestamp range"))?;
    let expected_end = expected_start
        .checked_add(3_600_000_000_000)
        .ok_or_else(|| invalid_orderbook_path(path, "hour end overflows timestamp range"))?;
    if event_start_utc_ns != expected_start || event_end_utc_ns != expected_end {
        return Err(invalid_orderbook_path(
            path,
            "event interval does not match the path's exact UTC hour",
        ));
    }
    if artifact.format != "jsonl.lz4"
        || logical_path.extension().and_then(|value| value.to_str()) != Some("lz4")
    {
        return Err(invalid_orderbook_path(
            path,
            "member is not an official jsonl.lz4 object",
        ));
    }
    let market = logical_path
        .file_stem()
        .and_then(|value| value.to_str())
        .filter(|value| !value.is_empty())
        .ok_or_else(|| invalid_orderbook_path(path, "missing market filename"))?;
    Ok(vec![
        AnnotationValue {
            field_id: MARKET_FIELD_ID,
            value: ScalarValue::Utf8(market.to_owned()),
        },
        AnnotationValue {
            field_id: DEX_FIELD_ID,
            value: ScalarValue::Utf8(PROVIDER_ID.to_owned()),
        },
    ])
}

fn invalid_orderbook_path(path: &str, reason: &str) -> HyperliquidLayoutError {
    HyperliquidLayoutError::InvalidOrderbookPath {
        path: path.to_owned(),
        reason: reason.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        DEX_FIELD_ID, MARKET_FIELD_ID, OFFICIAL_L2BOOK_DATASET, OFFICIAL_L2BOOK_SCHEMA,
        describe_artifact, evaluate_generation_layout_groups, evaluate_generation_layouts,
        layout_registry,
    };
    use carrack_backup_layout::{ScalarValue, plan_incremental_segments};
    use carrack_core::generation::{
        GenerationArtifact, GenerationManifest, GenerationStatus, GenerationVerification,
        LEGACY_MANIFEST_SCHEMA_V1, MANIFEST_SCHEMA,
    };

    fn orderbook_artifact(market: &str, sha: char) -> GenerationArtifact {
        GenerationArtifact {
            dataset: "hyperliquid_all_dex_perp_orderbook_1m".to_owned(),
            relative_path: format!(
                "hydromancer-reservoir/by_dex/xyz/orderbook/1m/perps/date=2026-07-30/{market}.parquet"
            ),
            format: "parquet".to_owned(),
            schema_id: "hydromancer-hyperliquid-perp-orderbook-1m/v1".to_owned(),
            event_start: "2026-07-30T00:00:00Z".to_owned(),
            event_end: "2026-07-31T00:00:00Z".to_owned(),
            bytes: 128,
            sha256: sha.to_string().repeat(64),
        }
    }

    fn official_l2book_artifact(market: &str, hour: u8, sha: char) -> GenerationArtifact {
        GenerationArtifact {
            dataset: OFFICIAL_L2BOOK_DATASET.to_owned(),
            relative_path: format!(
                "hyperliquid-archive/market_data/20260317/{hour:02}/l2Book/{market}.lz4"
            ),
            format: "jsonl.lz4".to_owned(),
            schema_id: OFFICIAL_L2BOOK_SCHEMA.to_owned(),
            event_start: format!("2026-03-17T{hour:02}:00:00Z"),
            event_end: format!("2026-03-17T{:02}:00:00Z", hour + 1),
            bytes: 256,
            sha256: sha.to_string().repeat(64),
        }
    }

    fn manifest(artifacts: Vec<GenerationArtifact>) -> GenerationManifest {
        GenerationManifest {
            schema: MANIFEST_SCHEMA.to_owned(),
            generation_id: "layout-test".to_owned(),
            provider: "hyperliquid".to_owned(),
            status: GenerationStatus::Exploratory,
            code_revision: "0".repeat(40),
            code_dirty: false,
            knowledge_cutoff: "2026-08-01T00:00:00Z".to_owned(),
            verification: GenerationVerification {
                digest_algorithm: "sha256".to_owned(),
                artifact_count: u64::try_from(artifacts.len()).expect("artifact count"),
                total_bytes: artifacts.iter().map(|artifact| artifact.bytes).sum(),
            },
            artifacts,
        }
    }

    #[test]
    fn registers_every_current_generation_schema() {
        let registry = layout_registry().expect("valid compiled registry");
        assert_eq!(registry.specs().len(), 11);
        assert!(
            registry
                .resolve(
                    "hyperliquid",
                    "hyperliquid_perp_fills_all",
                    "hydromancer-hyperliquid-perp-fills/v2"
                )
                .is_ok()
        );
    }

    #[test]
    fn derives_orderbook_annotations_without_reading_the_body() {
        let member =
            describe_artifact(&orderbook_artifact("xyz:XYZ100", 'a')).expect("member descriptor");
        assert_eq!(
            member
                .annotations
                .iter()
                .find(|value| value.field_id == MARKET_FIELD_ID)
                .map(|value| &value.value),
            Some(&ScalarValue::Utf8("xyz:XYZ100".to_owned()))
        );
        assert_eq!(
            member
                .annotations
                .iter()
                .find(|value| value.field_id == DEX_FIELD_ID)
                .map(|value| &value.value),
            Some(&ScalarValue::Utf8("xyz".to_owned()))
        );
    }

    #[test]
    fn generation_layout_is_input_order_independent() {
        let first = orderbook_artifact("xyz:AAA", 'a');
        let second = orderbook_artifact("xyz:BBB", 'b');
        let forward = evaluate_generation_layouts(&manifest(vec![first.clone(), second.clone()]))
            .expect("forward layout");
        let reverse =
            evaluate_generation_layouts(&manifest(vec![second, first])).expect("reverse layout");
        assert_eq!(forward, reverse);
        let groups = evaluate_generation_layout_groups(&manifest(vec![
            orderbook_artifact("xyz:AAA", 'a'),
            orderbook_artifact("xyz:BBB", 'b'),
        ]))
        .expect("layout groups");
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].members.len(), 2);
        assert_eq!(groups[0].plan.member_count, 2);
        let aaa_member_id = groups[0]
            .members
            .iter()
            .find(|member| member.logical_path.ends_with("xyz:AAA.parquet"))
            .expect("AAA member")
            .logical_member_id
            .as_str();
        let first_record = groups[0]
            .plan
            .records
            .iter()
            .find(|record| record.logical_member_id == aaa_member_id)
            .expect("AAA layout record");
        assert!(first_record.layout_revision.ends_with("/layout-v2"));
        assert_eq!(first_record.access_keys.len(), 2);
        assert_eq!(first_record.access_keys[0].name, "time_major");
        assert_eq!(first_record.access_keys[1].name, "entity_major");
        assert_eq!(
            first_record.access_keys[1].exact_match_tuple,
            vec![
                ScalarValue::Utf8("hyperliquid_all_dex_perp_orderbook_1m".to_owned()),
                ScalarValue::Utf8("xyz".to_owned()),
                ScalarValue::Utf8("xyz:AAA".to_owned()),
            ]
        );

        let mut legacy = manifest(vec![orderbook_artifact("xyz:LEGACY", 'c')]);
        legacy.schema = LEGACY_MANIFEST_SCHEMA_V1.to_owned();
        assert_eq!(
            evaluate_generation_layouts(&legacy)
                .expect("immutable legacy manifest")
                .len(),
            1
        );
    }

    #[test]
    fn official_hourly_members_share_day_pack_but_batch_by_market() {
        let groups = evaluate_generation_layout_groups(&manifest(vec![
            official_l2book_artifact("BTC", 20, 'a'),
            official_l2book_artifact("BTC", 21, 'b'),
            official_l2book_artifact("ETH", 20, 'c'),
        ]))
        .expect("official archive layout");
        assert_eq!(groups.len(), 1);
        let records = &groups[0].plan.records;
        let find = |suffix: &str| {
            let member_id = groups[0]
                .members
                .iter()
                .find(|member| member.logical_path.ends_with(suffix))
                .expect("official descriptor")
                .logical_member_id
                .as_str();
            records
                .iter()
                .find(|record| record.logical_member_id == member_id)
                .expect("official layout record")
        };
        let btc20 = find("/20/l2Book/BTC.lz4");
        let btc21 = find("/21/l2Book/BTC.lz4");
        let eth20 = find("/20/l2Book/ETH.lz4");
        assert_eq!(btc20.index_partition_tuple, btc21.index_partition_tuple);
        assert_eq!(btc20.usage_batch_tuple, btc21.usage_batch_tuple);
        assert_ne!(btc20.index_partition_tuple, eth20.index_partition_tuple);
        assert_ne!(btc20.usage_batch_tuple, eth20.usage_batch_tuple);
        assert_eq!(btc20.pack_affinity_tuple, btc21.pack_affinity_tuple);
        assert_eq!(btc20.pack_affinity_tuple, eth20.pack_affinity_tuple);
        assert!(btc20.batch_sort_tuple < btc21.batch_sort_tuple);
        assert_eq!(btc20.access_keys[1].name, "entity_major");
        assert_eq!(
            btc20.access_keys[1].exact_match_tuple,
            vec![
                ScalarValue::Utf8(OFFICIAL_L2BOOK_DATASET.to_owned()),
                ScalarValue::Utf8("hyperliquid".to_owned()),
                ScalarValue::Utf8("BTC".to_owned()),
            ]
        );
    }

    #[test]
    fn official_hourly_path_must_match_the_declared_event_interval() {
        let mut artifact = official_l2book_artifact("BTC", 20, 'a');
        artifact.event_start = "2026-03-17T19:00:00Z".to_owned();
        assert!(
            describe_artifact(&artifact)
                .expect_err("mismatched path interval")
                .to_string()
                .contains("event interval does not match")
        );
    }

    #[test]
    fn late_orderbook_member_creates_a_new_immutable_segment() {
        let first = orderbook_artifact("xyz:AAA", 'a');
        let second = orderbook_artifact("xyz:AAA", 'b');
        let mut second = second;
        second.relative_path = second
            .relative_path
            .replace("xyz:AAA.parquet", "late/xyz:AAA.parquet");
        let plan = evaluate_generation_layouts(&manifest(vec![first, second]))
            .expect("layout")
            .remove(0);
        let predecessor = vec![plan.records[0].logical_member_id.clone()];
        let segments = plan_incremental_segments(&plan, &predecessor).expect("late segment");
        assert_eq!(segments.new_member_count, 1);
        assert_eq!(segments.segments.len(), 1);
        assert_eq!(segments.segments[0].ordered_member_ids.len(), 1);
    }
}
