use crate::evaluate::canonical_digest;
use crate::{
    BatchSegment, LateMemberPolicy, LayoutError, LayoutPlan, SEGMENT_PLAN_SCHEMA, ScalarValue,
    SegmentPlan, validate_layout_plan,
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashSet};

#[derive(Serialize)]
struct SegmentPayload<'a> {
    usage_batch_tuple: &'a [ScalarValue],
    pack_affinity_tuple: &'a [ScalarValue],
    ordered_member_ids: &'a [String],
}

struct SegmentAccumulator<'a> {
    pack_affinity_tuple: &'a [ScalarValue],
    records: Vec<&'a crate::LayoutRecord>,
}

/// Plans only the immutable members absent from an exact predecessor set.
///
/// Existing members are never reopened or moved. A later member in an existing
/// usage batch therefore becomes a new immutable segment rather than mutating
/// an earlier pack contribution.
///
/// # Errors
///
/// Returns an error when predecessor IDs are duplicated or absent from the
/// current layout, one usage batch resolves to inconsistent pack affinities,
/// or canonical encoding fails.
pub fn plan_incremental_segments(
    layout: &LayoutPlan,
    predecessor_member_ids: &[String],
) -> Result<SegmentPlan, LayoutError> {
    validate_layout_plan(layout)?;
    let predecessor = validate_predecessor(layout, predecessor_member_ids)?;
    let predecessor_ids: Vec<&str> = predecessor.iter().copied().collect();
    let predecessor_member_root =
        canonical_digest(b"carrack-backup-predecessor-members/v1", &predecessor_ids)?;

    let grouped = group_new_members(layout, &predecessor)?;
    let (segments, new_member_count) = freeze_segments(grouped)?;

    Ok(SegmentPlan {
        schema: SEGMENT_PLAN_SCHEMA.to_owned(),
        layout_record_root: layout.record_root.clone(),
        predecessor_member_root,
        new_member_count,
        segments,
    })
}

fn validate_predecessor<'a>(
    layout: &'a LayoutPlan,
    predecessor_member_ids: &'a [String],
) -> Result<BTreeSet<&'a str>, LayoutError> {
    let current_ids: HashSet<&str> = layout
        .records
        .iter()
        .map(|record| record.logical_member_id.as_str())
        .collect();
    let mut predecessor = BTreeSet::new();
    for member_id in predecessor_member_ids {
        if !predecessor.insert(member_id.as_str()) {
            return Err(LayoutError::InvalidPredecessor(format!(
                "duplicate member ID {member_id:?}"
            )));
        }
        if !current_ids.contains(member_id.as_str()) {
            return Err(LayoutError::InvalidPredecessor(format!(
                "member ID {member_id:?} is absent from current membership"
            )));
        }
    }
    Ok(predecessor)
}

fn group_new_members<'a>(
    layout: &'a LayoutPlan,
    predecessor: &BTreeSet<&str>,
) -> Result<BTreeMap<Vec<ScalarValue>, SegmentAccumulator<'a>>, LayoutError> {
    let predecessor_batches: BTreeSet<&[ScalarValue]> = layout
        .records
        .iter()
        .filter(|record| predecessor.contains(record.logical_member_id.as_str()))
        .map(|record| record.usage_batch_tuple.as_slice())
        .collect();

    let mut grouped: BTreeMap<Vec<ScalarValue>, SegmentAccumulator<'_>> = BTreeMap::new();
    for record in &layout.records {
        if predecessor.contains(record.logical_member_id.as_str()) {
            continue;
        }
        if layout.late_members == LateMemberPolicy::RejectAfterSeal
            && predecessor_batches.contains(record.usage_batch_tuple.as_slice())
        {
            return Err(LayoutError::InvalidPredecessor(format!(
                "sealed usage batch {:?} received member {:?}",
                record.usage_batch_tuple, record.logical_member_id
            )));
        }
        match grouped.get_mut(&record.usage_batch_tuple) {
            Some(accumulator) => {
                if accumulator.pack_affinity_tuple != record.pack_affinity_tuple {
                    return Err(LayoutError::InvalidMember(format!(
                        "usage batch {:?} resolves to multiple pack affinities",
                        record.usage_batch_tuple
                    )));
                }
                accumulator.records.push(record);
            }
            None => {
                grouped.insert(
                    record.usage_batch_tuple.clone(),
                    SegmentAccumulator {
                        pack_affinity_tuple: &record.pack_affinity_tuple,
                        records: vec![record],
                    },
                );
            }
        }
    }
    Ok(grouped)
}

fn freeze_segments(
    grouped: BTreeMap<Vec<ScalarValue>, SegmentAccumulator<'_>>,
) -> Result<(Vec<BatchSegment>, u64), LayoutError> {
    let mut segments = Vec::with_capacity(grouped.len());
    let mut new_member_count = 0_u64;
    for (usage_batch_tuple, mut accumulator) in grouped {
        accumulator.records.sort_by(|left, right| {
            left.batch_sort_tuple
                .cmp(&right.batch_sort_tuple)
                .then_with(|| left.logical_member_id.cmp(&right.logical_member_id))
        });
        let ordered_member_ids: Vec<String> = accumulator
            .records
            .iter()
            .map(|record| record.logical_member_id.clone())
            .collect();
        new_member_count = new_member_count
            .checked_add(u64::try_from(ordered_member_ids.len()).map_err(|error| {
                LayoutError::InvalidMember(format!("segment member count conversion: {error}"))
            })?)
            .ok_or_else(|| {
                LayoutError::InvalidMember("segment member count overflow".to_owned())
            })?;
        let payload = SegmentPayload {
            usage_batch_tuple: &usage_batch_tuple,
            pack_affinity_tuple: accumulator.pack_affinity_tuple,
            ordered_member_ids: &ordered_member_ids,
        };
        let segment_digest = canonical_digest(b"carrack-backup-batch-segment/v1", &payload)?;
        segments.push(BatchSegment {
            usage_batch_tuple,
            pack_affinity_tuple: accumulator.pack_affinity_tuple.to_vec(),
            ordered_member_ids,
            segment_digest,
        });
    }
    Ok((segments, new_member_count))
}
