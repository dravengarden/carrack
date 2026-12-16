//! Independent policy wire and compiler for the incremental raw shadow lane.
//! Deliberately never constructs an `EffectiveDatasetPolicy`, authoritative
//! placement, discard policy or authoritative plan envelope.

use std::collections::BTreeMap;

use carrack_backup_pack::{
    canonical_physical_root_slug, carrenc1_encoded_bytes,
    carrenc1_max_plaintext_for_encoded_ceiling, validate_physical_root_slug,
};
use serde::{Deserialize, Serialize};

use super::bounds::{
    canonical_digest, resolve_tunable_bounds, validate_identifier, validate_non_empty_ascii,
};
use super::compile::{
    ensure_sink_eligible_for_gating, validate_archive_id, validate_inventory_integrity,
    validate_packing, validate_retention, validate_scheduling, validate_scrub, validate_slo_cost,
    validate_topology_against_endpoints,
};
use super::{
    ArchiveLifecycleMode, BackupPlacementPolicy, DatasetPolicyError, DatasetPolicyTemplate,
    EncryptionMode, IngestMode, MAX_CARRENC1_ENCODED_PACK_BYTES, MAX_EFFECTIVE_POLICY_BYTES,
    PackFormat, PackingPolicy, Replayability, SHADOW_CAPACITY_BYTES, SHADOW_MAX_GENERATION_OBJECTS,
    SHADOW_MAX_STORED_BYTES, SchedulingPolicy, ScrubPolicy, SinkInventoryEntry, SinkTransportClass,
    SloCostPolicy, StagingRetentionPolicy, TopologyLegPolicy, TopologySpec, TunableEnvelopeBounds,
    validate_topology_legs_against_specs,
};

/// Independent wire schema; never accepted by the authoritative compiler.
pub const SHADOW_POLICY_SCHEMA: &str = "carrack-shadow-dataset-policy/v1";

/// Explicit authority class. No authoritative variant exists on this wire.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ShadowPolicyMode {
    /// Verified copy for shadow recovery only; never source deletion authority.
    ShadowOnly,
}

/// Globally reserved dataset/archive/physical-root identity.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowArchiveIdentity {
    /// Dataset registry identity.
    pub dataset_id: String,
    /// Archive identity.
    pub archive_id: String,
    /// Physical root reservation.
    pub physical_root_slug: String,
}

/// Original source binding, supplied by trusted registration, not inferred
/// from the requested sink count.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowSourceIdentity {
    /// Existing source archive identity.
    pub identity: ShadowArchiveIdentity,
    /// Registered raw stream.
    pub stream_id: String,
    /// True replayability of the original source.
    pub replayability: Replayability,
}

/// Explicit preview input. No authoritative backup counts, mirrors, delivery
/// subscriptions or discard branch exist in the shadow policy.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowDatasetPolicySpec {
    /// Shadow schema.
    pub schema: String,
    /// Shadow-only mode.
    pub mode: ShadowPolicyMode,
    /// Separate reserved identity.
    pub identity: ShadowArchiveIdentity,
    /// Exact original registration expected by the operator.
    pub source: ShadowSourceIdentity,
    /// One required Google sink, never a selector.
    pub sink_id: String,
    /// Immutable layout reference.
    pub layout_spec_ref: String,
    /// Frozen encoder and pack geometry.
    pub packing: PackingPolicy,
    /// Mandatory CARRENC1.
    pub encryption_mode: EncryptionMode,
    /// Maximum D/R objects in a generation.
    pub max_generation_objects: u64,
    /// Maximum planned stored plaintext in a generation.
    pub max_generation_stored_bytes: u64,
    /// Bounded scoped scheduling.
    pub scheduling: SchedulingPolicy,
    /// Temporary-copy policy, not source/archive deletion authority.
    pub retention: StagingRetentionPolicy,
    /// Independent scrub cadence.
    pub scrub: ScrubPolicy,
    /// Scoped alerts.
    pub slo_cost: SloCostPolicy,
    /// Optional scalar envelope, independent of legacy dataset tunables.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunable_bounds: Option<TunableEnvelopeBounds>,
}

/// Exact Google destination projection from verified inventory metadata.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowDestination {
    /// Logical sink.
    pub sink_id: String,
    /// Account identity.
    pub account_id: String,
    /// Deduplicated physical destination.
    pub physical_destination_key: String,
    /// Endpoint generation.
    pub endpoint_generation: String,
    /// Verified immutable capability revision.
    pub capability_revision: String,
    /// Drive identity.
    pub drive_id: String,
    /// Pinned parent folder.
    pub root_folder_id: String,
    /// Disjoint create-only object-name prefix.
    pub object_prefix: String,
    /// Pinned upload/lookup grant identity (not a credential).
    pub grant_id: String,
}

/// Frozen policy and independent digest/geometry binding. It is intentionally
/// not convertible to an authoritative policy or plan envelope.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompiledShadowPolicy {
    /// Original shadow policy input.
    pub spec: ShadowDatasetPolicySpec,
    /// Exact selected Google principal and scope.
    pub destination: ShadowDestination,
    /// Selected-sink CARRENC1 encoded ceiling.
    pub effective_max_encoded_pack_bytes: u64,
    /// Frozen bounded tuning envelope.
    pub resolved_tunable_bounds: TunableEnvelopeBounds,
    /// Digest of the complete frozen policy (including source and destination).
    pub policy_content_digest_hex: String,
    /// Digest of the isolated scalar envelope.
    pub allowed_envelope_digest_hex: String,
    /// Digest of the exact destination scope.
    pub approved_destinations_digest_hex: String,
}

impl CompiledShadowPolicy {
    /// Shadow observations count as zero authoritative copies.
    #[must_use]
    pub const fn authoritative_replica_count(&self) -> u8 {
        0
    }

    /// Never source discard eligible.
    #[must_use]
    pub const fn discard_eligible(&self) -> bool {
        false
    }

    /// Never source retention/cutover eligible.
    #[must_use]
    pub const fn retention_eligible(&self) -> bool {
        false
    }

    /// Validate a finite list of stored plaintext pack sizes. Ordinal identity
    /// and signed plan/member verification are separate Control gates.
    ///
    /// # Errors
    /// Rejects empty/oversized plans, zero-size objects, CARRENC1 overflow or
    /// objects/generations exceeding the frozen bound.
    pub fn validate_generation_geometry(
        &self,
        stored_sizes: &[u64],
    ) -> Result<u64, DatasetPolicyError> {
        if stored_sizes.len() < 2 || stored_sizes.len() as u64 > self.spec.max_generation_objects {
            return Err(invalid("generation.objects", "outside frozen object count"));
        }
        let mut total = 0_u64;
        for &bytes in stored_sizes {
            let encoded = carrenc1_encoded_bytes(bytes)
                .map_err(|err| invalid("generation.object_bytes", &err.to_string()))?;
            if bytes == 0 || encoded > self.effective_max_encoded_pack_bytes {
                return Err(invalid(
                    "generation.object_bytes",
                    "outside frozen ciphertext ceiling",
                ));
            }
            total = total
                .checked_add(bytes)
                .ok_or_else(|| invalid("generation.stored_bytes", "integer overflow"))?;
        }
        if total > self.spec.max_generation_stored_bytes {
            return Err(invalid(
                "generation.stored_bytes",
                "outside frozen generation ceiling",
            ));
        }
        Ok(total)
    }
}

fn invalid(field: &'static str, reason: &str) -> DatasetPolicyError {
    DatasetPolicyError::InvalidField {
        field,
        reason: reason.to_owned(),
    }
}

fn validate_identity(identity: &ShadowArchiveIdentity) -> Result<(), DatasetPolicyError> {
    validate_identifier("dataset_id", &identity.dataset_id, 128)?;
    validate_archive_id(&identity.archive_id)?;
    validate_physical_root_slug(&identity.physical_root_slug)
        .map_err(|err| invalid("physical_root_slug", &err.to_string()))
}

fn validate_source(
    spec: &ShadowDatasetPolicySpec,
    registered_source: &ShadowSourceIdentity,
    reserved_identity: &ShadowArchiveIdentity,
) -> Result<(), DatasetPolicyError> {
    validate_identity(&spec.identity)?;
    validate_identity(&spec.source.identity)?;
    validate_identifier("stream_id", &spec.source.stream_id, 128)?;
    let source = &spec.source.identity;
    let shadow = &spec.identity;
    if &spec.source != registered_source
        || shadow != reserved_identity
        || shadow.dataset_id != shadow.archive_id
        || canonical_physical_root_slug(&shadow.archive_id)
            .ok()
            .as_deref()
            != Some(shadow.physical_root_slug.as_str())
        || spec.source.replayability == Replayability::DerivedRecomputable
        || [
            &source.dataset_id,
            &source.archive_id,
            &source.physical_root_slug,
        ]
        .iter()
        .any(|id| {
            [
                &shadow.dataset_id,
                &shadow.archive_id,
                &shadow.physical_root_slug,
            ]
            .contains(id)
        })
    {
        return Err(invalid(
            "shadow.identity",
            "requires independent reserved identity and exact registered raw source/replayability",
        ));
    }
    Ok(())
}

fn resolve_destination<'a>(
    spec: &ShadowDatasetPolicySpec,
    inventory: &'a [SinkInventoryEntry],
) -> Result<(&'a SinkInventoryEntry, ShadowDestination), DatasetPolicyError> {
    validate_inventory_integrity(inventory)?;
    let sink = inventory
        .iter()
        .find(|entry| entry.sink_id == spec.sink_id)
        .ok_or_else(|| invalid("sink_id", "missing from verified inventory"))?;
    ensure_sink_eligible_for_gating(sink, false)?;
    if sink.transport_class != SinkTransportClass::CloudApi
        || sink
            .tags
            .get("cf_provider_kind")
            .is_none_or(|v| v != "google_drive")
        || sink
            .tags
            .get("cf_policy_allows_lookup_verify")
            .is_none_or(|v| v != "true")
        || !sink
            .tags
            .get("cf_lookup_verify_datasets")
            .is_some_and(|v| v.split(',').any(|id| id.trim() == spec.identity.dataset_id))
    {
        return Err(invalid(
            "sink_id",
            "requires approved Google ArchiveSink lookup verification scope",
        ));
    }
    let tag = |key: &'static str| -> Result<String, DatasetPolicyError> {
        let value = sink
            .tags
            .get(key)
            .ok_or_else(|| invalid(key, "missing verified scope"))?;
        validate_non_empty_ascii(key, value, 256)?;
        Ok(value.clone())
    };
    let object_prefix = tag("cf_object_prefix")?;
    if !object_prefix.starts_with("carrack-v2-shadow-")
        || object_prefix.len() <= "carrack-v2-shadow-".len()
        || !object_prefix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    {
        return Err(invalid(
            "cf_object_prefix",
            "requires disjoint shadow object namespace",
        ));
    }
    Ok((
        sink,
        ShadowDestination {
            sink_id: sink.sink_id.clone(),
            account_id: sink.account_id.clone(),
            physical_destination_key: sink.physical_destination_key.clone(),
            endpoint_generation: sink.endpoint_generation.clone(),
            capability_revision: sink.capability_revision.clone(),
            drive_id: tag("cf_drive_id")?,
            root_folder_id: tag("cf_root_folder_id")?,
            object_prefix,
            grant_id: tag("cf_upload_grant_id")?,
        },
    ))
}

// This private projection only reuses structural/topology/envelope validators.
// It has deliberately invalid authoritative quorum semantics and is never
// compiled, returned or serialized as a legacy policy.
fn structural_projection(spec: &ShadowDatasetPolicySpec) -> DatasetPolicyTemplate {
    DatasetPolicyTemplate {
        replayability: spec.source.replayability,
        ingest_mode: IngestMode::StreamCollector,
        layout_spec_ref: spec.layout_spec_ref.clone(),
        packing: spec.packing.clone(),
        encryption_mode: spec.encryption_mode,
        backup: BackupPlacementPolicy {
            required_sinks: vec![],
            candidate_selector: None,
            min_authoritative_replicas: 0,
            min_distinct_failure_domains: 0,
            min_non_deletable_or_local_domains: 0,
            allow_managed_third_party_issuer: false,
            drive_checksum_plus_envelope_verify: false,
            discard_policy: None,
            single_sink_recovery: None,
            async_mirrors: vec![],
            read_preference: vec![],
        },
        scheduling: spec.scheduling.clone(),
        delivery_subscriptions: vec![],
        retention: spec.retention.clone(),
        scrub: spec.scrub.clone(),
        slo_cost: spec.slo_cost.clone(),
        tunable_bounds: spec.tunable_bounds.clone(),
    }
}

fn validate_geometry_and_topology(
    spec: &ShadowDatasetPolicySpec,
    inventory: &[SinkInventoryEntry],
    topologies: &BTreeMap<String, TopologySpec>,
    encoded_ceiling: u64,
) -> Result<TunableEnvelopeBounds, DatasetPolicyError> {
    validate_non_empty_ascii("layout_spec_ref", &spec.layout_spec_ref, 128)?;
    validate_packing(&spec.packing)?;
    if spec.packing.pack_format != PackFormat::Carrpkv2MemberCodecsV4
        || spec.packing.member_zstd_level != Some(3)
        || spec.packing.extent_bytes != Some(512 << 20)
        || spec.encryption_mode != EncryptionMode::Carrenc1Required
        || !(2..=SHADOW_MAX_GENERATION_OBJECTS).contains(&spec.max_generation_objects)
        || !(1..=SHADOW_MAX_STORED_BYTES).contains(&spec.max_generation_stored_bytes)
    {
        return Err(invalid(
            "shadow.geometry",
            "requires initial V4/zstd3/512 MiB/CARRENC1 bounded pilot geometry",
        ));
    }
    validate_scheduling(&spec.scheduling)?;
    validate_retention(&spec.retention)?;
    validate_scrub(&spec.scrub)?;
    validate_slo_cost(&spec.slo_cost)?;
    if spec.retention.safety_delay_ms < 60_000
        || spec.retention.archive_lifecycle != ArchiveLifecycleMode::Permanent
        || spec.retention.max_staging_bytes > SHADOW_CAPACITY_BYTES
    {
        return Err(invalid(
            "shadow.retention",
            "requires permanent archive and bounded temporary staging policy",
        ));
    }
    let projection = structural_projection(spec);
    validate_topology_against_endpoints(&projection, inventory)?;
    for leg in &spec.scheduling.topology_legs {
        let digest = leg.topology_revision_digest_hex();
        let topology = topologies
            .get(digest)
            .ok_or_else(|| invalid("shadow.topology", "missing pinned revision"))?;
        if super::compile_topology_spec_digest(topology)? != digest {
            return Err(invalid(
                "shadow.topology",
                "pinned revision digest mismatch",
            ));
        }
    }
    validate_topology_legs_against_specs(&spec.scheduling.topology_legs, topologies)?;
    for leg in &spec.scheduling.topology_legs {
        match leg {
            TopologyLegPolicy::CfProxy { target_sink, .. } if target_sink == &spec.sink_id => {}
            TopologyLegPolicy::Direct {
                target_sink,
                direct_only,
                direction,
                ..
            } if target_sink == &spec.sink_id
                || (*direct_only
                    && *direction == super::LegDirection::Download
                    && inventory.iter().any(|s| {
                        s.sink_id == *target_sink
                            && s.transport_class == SinkTransportClass::LocalArchive
                    })) => {}
            _ => {
                return Err(invalid(
                    "shadow.topology",
                    "only approved Google or direct-only host download legs",
                ));
            }
        }
    }
    let max_plaintext = carrenc1_max_plaintext_for_encoded_ceiling(encoded_ceiling)
        .map_err(|err| invalid("shadow.geometry", &err.to_string()))?;
    if spec.packing.compaction_target.target_pack_bytes > max_plaintext {
        return Err(invalid(
            "shadow.geometry",
            "selected sink cannot hold the target pack",
        ));
    }
    let bounds = resolve_tunable_bounds(&projection, encoded_ceiling)?;
    if bounds.max_staging_bytes.max > SHADOW_CAPACITY_BYTES {
        return Err(invalid(
            "shadow.tunable_bounds",
            "temporary staging envelope exceeds shared cap",
        ));
    }
    Ok(bounds)
}

/// Compile an exact shadow policy against an independently registered source,
/// reserved identity, fresh verified inventory and pinned topology revisions.
///
/// # Errors
/// Rejects identity/source drift, non-Google or unverified destinations,
/// duplicate physical inventory, unsafe topology, oversized pilot geometry
/// or an out-of-bounds tuning envelope.
pub fn compile_shadow_dataset_policy(
    spec: &ShadowDatasetPolicySpec,
    registered_source: &ShadowSourceIdentity,
    reserved_identity: &ShadowArchiveIdentity,
    inventory: &[SinkInventoryEntry],
    topologies: &BTreeMap<String, TopologySpec>,
) -> Result<CompiledShadowPolicy, DatasetPolicyError> {
    if spec.schema != SHADOW_POLICY_SCHEMA {
        return Err(DatasetPolicyError::InvalidSchema {
            expected: SHADOW_POLICY_SCHEMA,
            actual: spec.schema.clone(),
        });
    }
    validate_source(spec, registered_source, reserved_identity)?;
    let (sink, destination) = resolve_destination(spec, inventory)?;
    let ceiling = spec
        .packing
        .compaction_target
        .max_encoded_pack_bytes
        .min(sink.max_encoded_pack_bytes)
        .min(MAX_CARRENC1_ENCODED_PACK_BYTES);
    let bounds = validate_geometry_and_topology(spec, inventory, topologies, ceiling)?;
    let mut compiled = CompiledShadowPolicy {
        spec: spec.clone(),
        approved_destinations_digest_hex: canonical_digest(
            "carrack-shadow-destinations/v1",
            &destination,
        )?,
        allowed_envelope_digest_hex: canonical_digest("carrack-shadow-envelope/v1", &bounds)?,
        destination,
        effective_max_encoded_pack_bytes: ceiling,
        resolved_tunable_bounds: bounds,
        policy_content_digest_hex: String::new(),
    };
    compiled.policy_content_digest_hex = canonical_digest(SHADOW_POLICY_SCHEMA, &compiled)?;
    let size = serde_json::to_vec(&compiled)
        .map_err(|err| DatasetPolicyError::Serialization(err.to_string()))?
        .len();
    if size > MAX_EFFECTIVE_POLICY_BYTES {
        return Err(DatasetPolicyError::BoundExceeded {
            field: "shadow_policy",
            actual: size,
            limit: MAX_EFFECTIVE_POLICY_BYTES,
        });
    }
    Ok(compiled)
}
