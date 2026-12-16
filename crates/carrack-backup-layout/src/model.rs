use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum number of members evaluated in one bounded layout task.
pub(crate) const MAX_MEMBERS_PER_PLAN: usize = 1_000_000;
/// Maximum number of provider annotations carried by one member.
pub(crate) const MAX_ANNOTATIONS_PER_MEMBER: usize = 64;

/// Failure to validate or deterministically evaluate a backup layout.
#[derive(Debug, Error)]
pub enum LayoutError {
    /// A provider-owned layout specification violates the closed contract.
    #[error("invalid backup layout specification: {0}")]
    InvalidSpec(String),
    /// One member does not match the selected layout or its typed fields.
    #[error("invalid backup member: {0}")]
    InvalidMember(String),
    /// A layout registry contains an ambiguous duplicate key.
    #[error("duplicate backup layout registration: {0}")]
    DuplicateRegistration(String),
    /// No layout exists for an exact provider, dataset, and source schema.
    #[error("backup layout is not registered for {provider_id}/{dataset_id}/{source_schema_id}")]
    UnknownLayout {
        /// Provider identity requested by the caller.
        provider_id: String,
        /// Dataset identity requested by the caller.
        dataset_id: String,
        /// Provider schema identity requested by the caller.
        source_schema_id: String,
    },
    /// Canonical JSON encoding unexpectedly failed.
    #[error("encode canonical backup layout value: {0}")]
    CanonicalEncoding(String),
    /// The predecessor is not a subset of the current exact membership.
    #[error("invalid backup segment predecessor: {0}")]
    InvalidPredecessor(String),
}

/// Scalar types accepted in common fields and provider annotations.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum ScalarType {
    /// Unicode text serialized as UTF-8 JSON text.
    Utf8,
    /// Signed 64-bit integer.
    SignedInteger,
    /// Unsigned 64-bit integer.
    UnsignedInteger,
    /// Boolean value.
    Boolean,
    /// Fixed opaque byte string.
    FixedBytes,
    /// Signed nanoseconds since the Unix epoch in UTC.
    UtcNanoseconds,
}

/// Canonical typed scalar used in layout keys and frozen records.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum ScalarValue {
    /// Unicode text.
    Utf8(String),
    /// Signed integer.
    SignedInteger(i64),
    /// Unsigned integer.
    UnsignedInteger(u64),
    /// Boolean value.
    Boolean(bool),
    /// Opaque bytes encoded by Serde as an integer array.
    FixedBytes(Vec<u8>),
    /// Nanoseconds since the Unix epoch in UTC.
    UtcNanoseconds(i64),
}

impl ScalarValue {
    /// Returns the closed scalar type represented by this value.
    #[must_use]
    pub const fn scalar_type(&self) -> ScalarType {
        match self {
            Self::Utf8(_) => ScalarType::Utf8,
            Self::SignedInteger(_) => ScalarType::SignedInteger,
            Self::UnsignedInteger(_) => ScalarType::UnsignedInteger,
            Self::Boolean(_) => ScalarType::Boolean,
            Self::FixedBytes(_) => ScalarType::FixedBytes,
            Self::UtcNanoseconds(_) => ScalarType::UtcNanoseconds,
        }
    }
}

/// Closed references available to declarative layout terms.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FieldRef {
    /// Provider identity pinned by the selected specification.
    ProviderId,
    /// Source dataset identity.
    SourceDatasetId,
    /// Exact physical encoding.
    PhysicalFormat,
    /// Provider-owned decoder or schema identity.
    ProviderSchemaId,
    /// Inclusive event-time start in UTC nanoseconds.
    EventStartUtcNs,
    /// Exclusive event-time end in UTC nanoseconds.
    EventEndUtcNs,
    /// Exact member length.
    Bytes,
    /// Portable logical path.
    LogicalPath,
    /// Stable logical member identity.
    LogicalMemberId,
    /// Immutable upstream identity.
    SourceIdentity,
    /// Provider annotation selected by stable numeric field ID.
    Annotation {
        /// Stable provider-owned annotation field ID.
        field_id: u16,
    },
}

/// Closed transforms implemented identically by every layout evaluator.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Transform {
    /// Retain the exact typed source value.
    Identity,
    /// Extract the Gregorian UTC year from UTC nanoseconds.
    UtcYear,
    /// Convert UTC nanoseconds to a monotonically ordered Gregorian month.
    UtcMonth,
    /// Truncate UTC nanoseconds to a Unix-epoch UTC day number.
    UtcDay,
    /// Truncate UTC nanoseconds to a Unix-epoch UTC hour number.
    UtcHour,
    /// Truncate a signed, unsigned, or UTC integer by positive Euclidean quantum.
    Truncate {
        /// Positive truncation quantum.
        quantum: u64,
    },
    /// Map any typed scalar into a stable SHA-256 bucket.
    DeterministicBucket {
        /// Non-zero number of buckets.
        buckets: u32,
    },
}

/// One field and transform in a canonical tuple.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct KeyTerm {
    /// Common or provider-annotation field.
    pub field: FieldRef,
    /// Closed deterministic transform.
    pub transform: Transform,
}

/// One declared provider annotation field.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AnnotationField {
    /// Stable numeric field ID, never reused with another meaning.
    pub field_id: u16,
    /// Human-readable stable field name.
    pub name: String,
    /// Closed scalar type.
    pub scalar_type: ScalarType,
    /// Whether every member must provide the annotation.
    pub required: bool,
}

/// One typed provider annotation attached to an exact member.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub struct AnnotationValue {
    /// Stable numeric field ID declared by the layout.
    pub field_id: u16,
    /// Typed scalar value.
    pub value: ScalarValue,
}

/// Named executable access posture used to build secondary lookup indexes.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AccessShape {
    /// Stable access-shape name such as `time_major`.
    pub name: String,
    /// Exact-match tuple supplied by readers before applying an event window.
    pub exact_match: Vec<KeyTerm>,
    /// Closed event-time selection and ordering posture.
    pub time_mode: AccessTimeMode,
}

/// Event-time semantics attached to one provider-declared access shape.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AccessTimeMode {
    /// Select members whose common event interval overlaps the requested window.
    EventIntervalOverlap,
}

/// One evaluated exact-match key for a named access shape.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AccessKey {
    /// Stable access-shape name from the exact provider layout.
    pub name: String,
    /// Evaluated provider-declared exact-match tuple.
    pub exact_match_tuple: Vec<ScalarValue>,
    /// Frozen event-time semantics for this lookup key.
    pub time_mode: AccessTimeMode,
}

/// Provider hint consumed later by a destination-specific physical planner.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StandaloneHint {
    /// No semantic preference; physical policy remains authoritative.
    None,
    /// Prefer preserving the native object when destination policy permits.
    PreferNative,
    /// Resolve the preference from one required Boolean annotation.
    AnnotationBoolean {
        /// Stable Boolean annotation field ID.
        field_id: u16,
    },
}

/// How immutable members arriving after an earlier backup set are represented.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LateMemberPolicy {
    /// Later members create a new immutable contribution to the usage batch.
    NewImmutableSegment,
    /// The partition is sealed and later members must fail planning.
    RejectAfterSeal,
}

/// Provider-owned declarative layout for one exact dataset schema.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LayoutSpec {
    /// Layout document schema identity.
    pub schema: String,
    /// Provider identity.
    pub provider_id: String,
    /// Dataset identity.
    pub dataset_id: String,
    /// Exact provider schema identity.
    pub source_schema_id: String,
    /// Immutable provider-owned layout revision.
    pub layout_revision: String,
    /// Closed provider annotations accepted by this layout.
    pub annotation_fields: Vec<AnnotationField>,
    /// Fields used to prune logical manifest shards.
    pub index_partition: Vec<KeyTerm>,
    /// Fields identifying the data-specific retrieval batch.
    pub usage_batch: Vec<KeyTerm>,
    /// Maximum semantic boundary within which physical co-location is allowed.
    pub pack_affinity: Vec<KeyTerm>,
    /// Stable total order within one usage batch.
    pub batch_sort: Vec<KeyTerm>,
    /// Boundaries that must appear untransformed in `pack_affinity`.
    pub forbidden_co_location: Vec<FieldRef>,
    /// Named expected reader access postures.
    pub access_shapes: Vec<AccessShape>,
    /// Semantic native-object preference.
    pub standalone_hint: StandaloneHint,
    /// Immutable late-member behavior.
    pub late_members: LateMemberPolicy,
}

/// Explicit byte-pinned input to deterministic layout evaluation.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MemberDescriptor {
    /// Provider identity.
    pub provider_id: String,
    /// Stable logical member identity.
    pub logical_member_id: String,
    /// Portable normalized logical path.
    pub logical_path: String,
    /// Source dataset identity.
    pub source_dataset_id: String,
    /// Exact physical encoding.
    pub physical_format: String,
    /// Provider-owned schema or decoder identity.
    pub provider_schema_id: String,
    /// Inclusive event-time start in UTC nanoseconds.
    pub event_start_utc_ns: i64,
    /// Exclusive event-time end in UTC nanoseconds.
    pub event_end_utc_ns: i64,
    /// Exact member length.
    pub bytes: u64,
    /// Lowercase SHA-256 of exact member bytes.
    pub sha256: String,
    /// Stable immutable upstream identity.
    pub source_identity: String,
    /// Canonically typed provider annotations.
    pub annotations: Vec<AnnotationValue>,
}

/// Frozen semantic classification for exactly one logical member.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LayoutRecord {
    /// Record schema identity.
    pub schema: String,
    /// Provider identity.
    pub provider_id: String,
    /// Source dataset identity.
    pub source_dataset_id: String,
    /// Exact provider schema identity.
    pub provider_schema_id: String,
    /// Stable logical member identity.
    pub logical_member_id: String,
    /// Immutable layout revision that classified the member.
    pub layout_revision: String,
    /// Typed logical-index partition tuple.
    pub index_partition_tuple: Vec<ScalarValue>,
    /// Typed semantic usage-batch tuple.
    pub usage_batch_tuple: Vec<ScalarValue>,
    /// Typed maximum physical co-location boundary.
    pub pack_affinity_tuple: Vec<ScalarValue>,
    /// Typed total-order tuple within one usage batch.
    pub batch_sort_tuple: Vec<ScalarValue>,
    /// Evaluated secondary lookup keys in declaration order.
    pub access_keys: Vec<AccessKey>,
    /// Whether provider semantics prefer the member to remain native.
    pub standalone_hint: bool,
}

/// Frozen deterministic output for one exact layout and member set.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LayoutPlan {
    /// Layout-plan schema identity.
    pub schema: String,
    /// Digest of the exact declarative layout specification.
    pub layout_spec_digest: String,
    /// Digest of canonical exact member descriptors.
    pub member_root: String,
    /// Digest of canonical frozen layout records.
    pub record_root: String,
    /// Immutable late-member behavior inherited from the exact layout.
    pub late_members: LateMemberPolicy,
    /// Number of covered logical members.
    pub member_count: u64,
    /// Sum of exact member lengths.
    pub total_logical_bytes: u64,
    /// Records sorted by logical member identity.
    pub records: Vec<LayoutRecord>,
}

/// Newly added immutable contribution to one semantic usage batch.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BatchSegment {
    /// Typed semantic usage-batch identity.
    pub usage_batch_tuple: Vec<ScalarValue>,
    /// Typed pack-affinity boundary shared by all segment members.
    pub pack_affinity_tuple: Vec<ScalarValue>,
    /// Member identities in provider-declared total order.
    pub ordered_member_ids: Vec<String>,
    /// Domain-separated digest of this immutable segment payload.
    pub segment_digest: String,
}

/// Frozen incremental segment plan relative to one predecessor membership.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SegmentPlan {
    /// Segment-plan schema identity.
    pub schema: String,
    /// Layout record root consumed by the incremental planner.
    pub layout_record_root: String,
    /// Digest of the canonically sorted predecessor member identities.
    pub predecessor_member_root: String,
    /// Number of members not present in the predecessor.
    pub new_member_count: u64,
    /// Immutable segments sorted by usage-batch tuple.
    pub segments: Vec<BatchSegment>,
}
