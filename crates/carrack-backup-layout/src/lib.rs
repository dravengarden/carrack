//! Deterministic, source-neutral contracts for data-specific backup layouts.
//!
//! Providers declare semantic selection and batching. This crate validates and
//! evaluates those declarations without reading member bodies, choosing a
//! backup destination, or constructing physical packs.

mod evaluate;
mod model;
mod registry;
mod segment;

pub use evaluate::{
    evaluate_layout, logical_member_id, validate_layout_members, validate_layout_plan,
};
pub use model::{
    AccessKey, AccessShape, AccessTimeMode, AnnotationField, AnnotationValue, BatchSegment,
    FieldRef, KeyTerm, LateMemberPolicy, LayoutError, LayoutPlan, LayoutRecord, LayoutSpec,
    MemberDescriptor, ScalarType, ScalarValue, SegmentPlan, StandaloneHint, Transform,
};
pub use registry::LayoutRegistry;
pub use segment::plan_incremental_segments;

/// Schema identity for provider-owned backup layout specifications.
pub const LAYOUT_SCHEMA: &str = "carrack-backup-layout/v2";
/// Schema identity for frozen layout plans.
pub const LAYOUT_PLAN_SCHEMA: &str = "carrack-backup-layout-plan/v1";
/// Schema identity for frozen layout records.
pub const LAYOUT_RECORD_SCHEMA: &str = "carrack-backup-layout-record/v2";
/// Schema identity for incremental semantic segment plans.
pub const SEGMENT_PLAN_SCHEMA: &str = "carrack-backup-segment-plan/v1";
