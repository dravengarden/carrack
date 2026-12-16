#[cfg(feature = "writer")]
use crate::PackPlan;
use crate::hash::canonical_bytes;
use crate::verify::FORMAT_VERSION;
use crate::{
    COMPRESSIBLE_FORMAT_VERSION, COMPRESSIBLE_PACK_FOOTER_SCHEMA,
    COMPRESSIBLE_PACK_FORMAT_REVISION, MEMBER_CODECS_V4_FORMAT_VERSION, PackError, PackFooter,
    PackFooterMember, PackMemberPlan, RAW_PACK_FOOTER_SCHEMA, RAW_PACK_FORMAT_REVISION,
    RAW_PACK_HEADER_BYTES, V4_PACK_FOOTER_SCHEMA, V4_PACK_FORMAT_REVISION,
};
use std::io::Write;

const FOOTER_PREFIX: &[u8] = br#"{"schema":"carrack-raw-pack-footer/v2","format_revision":"carrack-raw-pack/v2","header_bytes":32,"member_bytes":"#;
const V3_FOOTER_PREFIX: &[u8] = br#"{"schema":"carrack-raw-pack-footer/v3","format_revision":"carrack-raw-pack/v3","header_bytes":32,"member_bytes":"#;
const V4_FOOTER_PREFIX: &[u8] = br#"{"schema":"carrack-raw-pack-footer/v4","format_revision":"carrack-raw-pack/v4","header_bytes":32,"member_bytes":"#;
const FOOTER_MEMBERS_PREFIX: &[u8] = b",\"members\":[";
pub(crate) const FOOTER_SUFFIX: &[u8] = b"]}";

pub(crate) fn footer_member(plan: &PackMemberPlan) -> PackFooterMember {
    PackFooterMember {
        logical_member_id: plan.logical_member_id.clone(),
        logical_path_digest: plan.logical_path_digest.clone(),
        offset: plan.offset,
        length: plan.length,
        sha256: plan.sha256.clone(),
        encoding: None,
    }
}

#[cfg(feature = "writer")]
pub(crate) fn pack_footer(plan: &PackPlan) -> PackFooter {
    PackFooter {
        schema: RAW_PACK_FOOTER_SCHEMA.to_owned(),
        format_revision: RAW_PACK_FORMAT_REVISION.to_owned(),
        header_bytes: RAW_PACK_HEADER_BYTES,
        member_bytes: plan.member_payload_bytes,
        members: plan.members.iter().map(footer_member).collect(),
    }
}

pub(crate) fn encode_footer(footer: &PackFooter) -> Result<Vec<u8>, PackError> {
    let version = footer_wire_version(footer)?;
    let mut encoded = Vec::new();
    write_footer_start(&mut encoded, version, footer.member_bytes)?;
    for (index, member) in footer.members.iter().enumerate() {
        write_footer_member(&mut encoded, index, member)?;
    }
    encoded.extend_from_slice(FOOTER_SUFFIX);
    Ok(encoded)
}

pub(crate) fn footer_wire_version(footer: &PackFooter) -> Result<u16, PackError> {
    if footer.header_bytes == RAW_PACK_HEADER_BYTES {
        match (footer.schema.as_str(), footer.format_revision.as_str()) {
            (RAW_PACK_FOOTER_SCHEMA, RAW_PACK_FORMAT_REVISION) => return Ok(FORMAT_VERSION),
            (COMPRESSIBLE_PACK_FOOTER_SCHEMA, COMPRESSIBLE_PACK_FORMAT_REVISION) => {
                return Ok(COMPRESSIBLE_FORMAT_VERSION);
            }
            (V4_PACK_FOOTER_SCHEMA, V4_PACK_FORMAT_REVISION) => {
                return Ok(MEMBER_CODECS_V4_FORMAT_VERSION);
            }
            _ => {}
        }
    }
    Err(PackError::Corrupt(
        "unsupported recovery-footer identity".to_owned(),
    ))
}

pub(crate) fn write_footer_start(
    output: &mut impl Write,
    version: u16,
    logical_bytes: u64,
) -> Result<(), PackError> {
    let prefix = match version {
        FORMAT_VERSION => FOOTER_PREFIX,
        COMPRESSIBLE_FORMAT_VERSION => V3_FOOTER_PREFIX,
        MEMBER_CODECS_V4_FORMAT_VERSION => V4_FOOTER_PREFIX,
        _ => {
            return Err(PackError::InvalidInput(
                "unsupported pack footer version".to_owned(),
            ));
        }
    };
    output
        .write_all(prefix)
        .and_then(|()| write!(output, "{logical_bytes}"))
        .and_then(|()| output.write_all(FOOTER_MEMBERS_PREFIX))
        .map_err(|error| PackError::CanonicalEncoding(error.to_string()))
}

pub(crate) fn write_footer_member(
    output: &mut impl Write,
    index: usize,
    member: &PackFooterMember,
) -> Result<(), PackError> {
    if index > 0 {
        output
            .write_all(b",")
            .map_err(|error| PackError::CanonicalEncoding(error.to_string()))?;
    }
    serde_json::to_writer(output, member)
        .map_err(|error| PackError::CanonicalEncoding(error.to_string()))
}

const _: () = assert!(V3_FOOTER_PREFIX.len() == FOOTER_PREFIX.len());
const _: () = assert!(V4_FOOTER_PREFIX.len() == FOOTER_PREFIX.len());

pub(crate) fn footer_length_for_members(
    members: &[PackMemberPlan],
    member_bytes: u64,
) -> Result<u64, PackError> {
    let entry_bytes = members.iter().try_fold(0_u64, |total, member| {
        total
            .checked_add(footer_member_length(member)?)
            .ok_or_else(|| PackError::InvalidInput("footer entry length overflow".to_owned()))
    })?;
    footer_length_from_parts(member_bytes, entry_bytes, members.len())
}

pub(crate) fn footer_member_length(member: &PackMemberPlan) -> Result<u64, PackError> {
    u64::try_from(canonical_bytes(&footer_member(member))?.len()).map_err(|error| {
        PackError::InvalidInput(format!("footer member length conversion: {error}"))
    })
}

pub(crate) fn footer_length_from_parts(
    member_bytes: u64,
    entry_bytes: u64,
    member_count: usize,
) -> Result<u64, PackError> {
    let separators = u64::try_from(member_count.saturating_sub(1)).map_err(|error| {
        PackError::InvalidInput(format!("footer separator count conversion: {error}"))
    })?;
    [
        u64::try_from(FOOTER_PREFIX.len()),
        u64::try_from(member_bytes.to_string().len()),
        u64::try_from(FOOTER_MEMBERS_PREFIX.len()),
        Ok(entry_bytes),
        Ok(separators),
        u64::try_from(FOOTER_SUFFIX.len()),
    ]
    .into_iter()
    .try_fold(0_u64, |total, part| {
        let part = part.map_err(|error| {
            PackError::InvalidInput(format!("footer component length conversion: {error}"))
        })?;
        total
            .checked_add(part)
            .ok_or_else(|| PackError::InvalidInput("footer length overflow".to_owned()))
    })
}

#[cfg(all(test, feature = "writer"))]
mod tests {
    use super::{encode_footer, pack_footer};
    use crate::{PackMemberPlan, PackPlan, RAW_PACK_HEADER_BYTES};
    use carrack_backup_layout::ScalarValue;

    #[test]
    fn manual_footer_encoding_matches_serde_canonical_bytes() {
        let plan = PackPlan {
            pack_plan_digest: "a".repeat(64),
            pack_affinity_tuple: vec![ScalarValue::Utf8("fixture".to_owned())],
            batch_segment_digests: vec!["b".repeat(64)],
            members: vec![PackMemberPlan {
                logical_member_id: "member-quote-\"-unicode-海".to_owned(),
                logical_path_digest: "c".repeat(64),
                offset: RAW_PACK_HEADER_BYTES,
                length: 7,
                sha256: "d".repeat(64),
                batch_segment_digest: "b".repeat(64),
                usage_batch_tuple: vec![ScalarValue::Utf8("batch".to_owned())],
            }],
            member_payload_bytes: 7,
            footer_bytes: 0,
            complete_pack_bytes: 0,
        };
        let footer = pack_footer(&plan);
        assert_eq!(
            encode_footer(&footer).expect("manual footer"),
            serde_json::to_vec(&footer).expect("serde footer")
        );
    }
}
