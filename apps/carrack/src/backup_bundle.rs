//! Immutable production bundle construction for one accepted Hyperliquid backup set.

use anyhow::{Context as _, Result, bail, ensure};
use carrack_backup_contract::{
    AcceptedPredecessorReplica, BackupSetBinding, BundleObjectSource, ContentObjectKind,
    DestinationBinding, MAXIMUM_REPLICA_CONTENT_AUTHORITY_BYTES, PreparedDataObject,
    ReplicaContentAuthorityArtifact, ReplicaPlanPredecessor, ReplicaPlanRequest,
    VerificationPolicy, compile_incremental_production_bundle_manifest,
    compile_production_bundle_complete, compile_production_bundle_manifest,
    compile_replica_content_plan, decode_replica_content_authority,
};
use carrack_backup_index::{
    LayoutGroup, LogicalIndex, LogicalIndexPolicy, LogicalIndexRequest, LogicalMemberRecord,
    ReplicaIndex, build_logical_index, decode_logical_index, decode_logical_index_root,
    decode_logical_manifest_list_page, decode_replica_index, decode_replica_index_root,
    decode_replica_manifest_list_page, read_logical_members,
};
use carrack_backup_pack::{
    PHYSICAL_PLANNER_REVISION_V5, PackError, PhysicalPlanArtifact, PhysicalPlanPolicy,
    PhysicalPlanRequest, physical_new_member_root, plan_physical_members, write_extent_set,
    write_pack,
};
use carrack_core::generation::GenerationManifest;
use carrack_transfer_contract::CapabilitySupport;
use clap::Args;
use hyperliquid_provider::backup_layout::{evaluate_generation_layout_groups, layout_registry};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

const AUTHORITY_SCHEMA: &str = "carrack-backup-production-bundle-authority/v3";
const INCREMENTAL_AUTHORITY_SCHEMA: &str = "carrack-backup-production-bundle-authority/v4";
const MAX_MANIFEST_BYTES: u64 = 256 * 1024 * 1024;
const MAX_AUTHORITY_BYTES: u64 = 4 * 1024 * 1024;
const MAX_INDEX_OBJECT_BYTES: u64 = 128 * 1024 * 1024;
const STREAM_BUFFER_BYTES: usize = 1024 * 1024;

/// Exact accepted inputs for one local production-bundle compilation.
#[derive(Debug, Args)]
pub(super) struct PrepareBundleOptions {
    /// Exact explicit Hyperliquid generation manifest.
    #[arg(long)]
    pub(super) manifest: PathBuf,
    /// Absolute immutable snapshot root containing the manifest paths.
    #[arg(long)]
    pub(super) source_root: PathBuf,
    /// Exact control-plane backup-set, destination, policy, and verification bindings.
    #[arg(long)]
    pub(super) authority: PathBuf,
    /// Complete verified predecessor cache produced by the prior publication.
    #[arg(long)]
    pub(super) predecessor_state: Option<PathBuf>,
    /// Absolute parent for content-addressed immutable bundle directories.
    #[arg(long)]
    pub(super) output_root: PathBuf,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ProductionBundleAuthority {
    schema: String,
    backup_set: BackupSetBinding,
    destination: DestinationBinding,
    physical_policy: PhysicalPlanPolicy,
    verification: VerificationPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    predecessor: Option<AcceptedPredecessorReplica>,
}

struct LoadedPredecessor {
    binding: AcceptedPredecessorReplica,
    logical: LogicalIndex,
    replica: ReplicaIndex,
    content: ReplicaContentAuthorityArtifact,
}

struct BundlePlan {
    predecessor: Option<LoadedPredecessor>,
    logical_index: LogicalIndex,
    logical_members: Vec<LogicalMemberRecord>,
    source_paths: BTreeMap<String, String>,
    physical_plan: PhysicalPlanArtifact,
}

enum LocalObjectBody {
    Memory(Vec<u8>),
    Staged(PathBuf),
}

type ObjectKey = (ContentObjectKind, String);

/// Builds a sealed, content-addressed upload bundle without discovering files.
pub(super) fn run(options: &PrepareBundleOptions) -> Result<PathBuf> {
    validate_root(&options.source_root, false, "source snapshot")?;
    validate_root(&options.output_root, true, "bundle output")?;
    let (manifest, _, manifest_digest) =
        read_json(&options.manifest, MAX_MANIFEST_BYTES, "generation manifest")?;
    let (authority, _, _) = read_json::<ProductionBundleAuthority>(
        &options.authority,
        MAX_AUTHORITY_BYTES,
        "production bundle authority",
    )?;
    validate_early_authority(
        &manifest,
        &manifest_digest,
        &authority,
        options.predecessor_state.as_deref(),
    )?;
    let BundlePlan {
        predecessor,
        logical_index,
        logical_members,
        source_paths,
        physical_plan,
    } = plan_bundle(options, &manifest, &authority)?;

    let temporary = tempfile::Builder::new()
        .prefix(".carrack-production-bundle-")
        .tempdir_in(&options.output_root)
        .with_context(|| {
            format!(
                "create private bundle staging directory below {}",
                options.output_root.display()
            )
        })?;
    let staging_dir = temporary.path().join("staging");
    let objects_dir = temporary.path().join("objects");
    fs::create_dir(&staging_dir).context("create bundle object staging directory")?;
    fs::create_dir(&objects_dir).context("create sealed bundle object directory")?;

    let (prepared, mut local_bodies) = seal_data_objects(
        &staging_dir,
        &options.source_root,
        &source_paths,
        &logical_members,
        &physical_plan,
    )?;
    add_index_bodies(&mut local_bodies, &logical_index, &physical_plan)?;
    let contract = compile_bundle_contract(
        &authority,
        &logical_index,
        &physical_plan,
        predecessor.as_ref(),
        prepared,
    )?;

    let bundle_sources = materialize_bundle_objects(
        &contract,
        &objects_dir,
        &options.source_root,
        &manifest,
        &mut local_bodies,
    )?;
    ensure!(
        local_bodies.is_empty(),
        "sealed bundle contains an unreferenced generated object"
    );
    if let Some(predecessor) = &predecessor {
        persist_predecessor_bundle(temporary.path(), predecessor)?;
    }
    let bundle = if let Some(predecessor) = &predecessor {
        compile_incremental_production_bundle_manifest(
            &contract,
            bundle_sources,
            &predecessor.content,
        )
    } else {
        compile_production_bundle_manifest(&contract, bundle_sources)
    }
    .context("compile exact local bundle manifest")?;

    write_new(&temporary.path().join("contract.json"), &contract.body)?;
    write_new(&temporary.path().join("bundle.json"), &bundle.body)?;
    let complete = compile_production_bundle_complete(&contract, &bundle)
        .context("compile production bundle completion marker")?;
    write_new(&temporary.path().join("COMPLETE.json"), &complete)?;
    fs::remove_dir(&staging_dir).context("remove empty private staging directory")?;
    sync_directory(&objects_dir)?;
    sync_directory(temporary.path())?;

    let final_path = options.output_root.join(&contract.sha256);
    ensure!(
        !final_path.exists(),
        "production bundle already exists at {}",
        final_path.display()
    );
    let temporary_path = temporary.keep();
    fs::rename(&temporary_path, &final_path).with_context(|| {
        format!(
            "atomically publish production bundle {}",
            final_path.display()
        )
    })?;
    sync_directory(&options.output_root)?;
    Ok(final_path)
}

fn compile_bundle_contract(
    authority: &ProductionBundleAuthority,
    logical_index: &LogicalIndex,
    physical_plan: &PhysicalPlanArtifact,
    predecessor: Option<&LoadedPredecessor>,
    prepared_data_objects: Vec<PreparedDataObject>,
) -> Result<carrack_backup_contract::ReplicaContentPlanArtifact> {
    compile_replica_content_plan(ReplicaPlanRequest {
        backup_set: authority.backup_set.clone(),
        destination: authority.destination.clone(),
        logical_index,
        physical_plan,
        physical_policy: &authority.physical_policy,
        predecessor: predecessor.map(|predecessor| ReplicaPlanPredecessor {
            binding: predecessor.binding.clone(),
            logical_index: &predecessor.logical,
            replica_index: &predecessor.replica,
        }),
        prepared_data_objects,
        verification: authority.verification.clone(),
    })
    .context("compile exact production replica contract")
}

fn plan_bundle(
    options: &PrepareBundleOptions,
    manifest: &GenerationManifest,
    authority: &ProductionBundleAuthority,
) -> Result<BundlePlan> {
    let predecessor = options
        .predecessor_state
        .as_deref()
        .map(|path| load_predecessor_state(path, authority))
        .transpose()?;
    let logical_index = build_hyperliquid_index(
        manifest,
        predecessor.as_ref().map(|predecessor| &predecessor.logical),
    )?;
    let logical_members =
        read_logical_members(&logical_index).context("read complete logical index")?;
    validate_logical_authority(&authority.backup_set, &logical_index)?;
    let source_paths = bind_source_paths(manifest, &logical_members)?;
    let physical_members = new_physical_members(
        &logical_members,
        predecessor.as_ref().map(|predecessor| &predecessor.logical),
    )?;
    let physical_plan = build_physical_plan(
        &logical_index,
        &physical_members,
        &authority.physical_policy,
        predecessor.as_ref().map(|predecessor| &predecessor.replica),
    )?;
    Ok(BundlePlan {
        predecessor,
        logical_index,
        logical_members,
        source_paths,
        physical_plan,
    })
}

fn validate_early_authority(
    manifest: &GenerationManifest,
    manifest_digest: &str,
    authority: &ProductionBundleAuthority,
    predecessor_state: Option<&Path>,
) -> Result<()> {
    ensure!(
        matches!(
            (
                authority.schema.as_str(),
                authority.predecessor.as_ref(),
                predecessor_state
            ),
            (AUTHORITY_SCHEMA, None, None) | (INCREMENTAL_AUTHORITY_SCHEMA, Some(_), Some(_))
        ),
        "unsupported bundle authority schema"
    );
    ensure!(
        authority.backup_set.backup_set_id == manifest.generation_id,
        "backup-set identity does not match the exact generation"
    );
    ensure!(
        authority.backup_set.accepted_member_manifest_sha256 == manifest_digest,
        "accepted source-manifest digest does not match exact input bytes"
    );
    let endpoint = authority
        .destination
        .transfer_endpoint
        .as_ref()
        .context("production bundle requires a generic destination endpoint")?;
    ensure!(
        authority.physical_policy.destination.generation == endpoint.driver.capability_generation
            && authority.physical_policy.destination.capability_digest
                == endpoint.driver_descriptor_sha256
            && authority.physical_policy.destination.maximum_object_bytes
                == endpoint.driver.limits.maximum_object_bytes
            && authority.physical_policy.destination.exact_range_reads
                == (endpoint.driver.capabilities.exact_range_read == CapabilitySupport::Supported)
            && authority.physical_policy.destination.maximum_range_bytes
                == (endpoint.driver.capabilities.exact_range_read == CapabilitySupport::Supported)
                    .then_some(endpoint.driver.limits.maximum_range_bytes)
            && authority.physical_policy.planner_revision == PHYSICAL_PLANNER_REVISION_V5,
        "physical policy must bind the exact destination and empty-member-aware planner v5"
    );
    Ok(())
}

fn build_hyperliquid_index(
    manifest: &GenerationManifest,
    predecessor: Option<&LogicalIndex>,
) -> Result<LogicalIndex> {
    let registry = layout_registry().context("build Hyperliquid backup layout registry")?;
    let layout_groups = evaluate_generation_layout_groups(manifest)
        .context("evaluate exact Hyperliquid generation layouts")?
        .into_iter()
        .map(|group| LayoutGroup {
            plan: group.plan,
            members: group.members,
        })
        .collect();
    build_logical_index(
        &LogicalIndexRequest {
            backup_set_id: manifest.generation_id.clone(),
            layout_registry: registry,
            layout_groups,
            policy: LogicalIndexPolicy::production_v1(),
        },
        predecessor,
    )
    .context("build provider-derived production logical index")
}

fn validate_logical_authority(binding: &BackupSetBinding, index: &LogicalIndex) -> Result<()> {
    ensure!(
        binding.source_membership_root == index.root.source_membership_root
            && binding.layout_registry_root == index.root.layout_registry_root
            && binding.logical_index_root_sha256 == index.root_sha256
            && binding.member_count == index.root.member_count
            && binding.total_logical_bytes == index.root.total_logical_bytes,
        "accepted backup-set binding does not match the recomputed provider index"
    );
    Ok(())
}

fn build_physical_plan(
    logical_index: &LogicalIndex,
    members: &[LogicalMemberRecord],
    policy: &PhysicalPlanPolicy,
    predecessor: Option<&ReplicaIndex>,
) -> Result<PhysicalPlanArtifact> {
    let expected_new_member_root =
        physical_new_member_root(members).context("root exact physical members")?;
    plan_physical_members(&PhysicalPlanRequest {
        logical_root_sha256: logical_index.root_sha256.clone(),
        predecessor_replica_root_sha256: predecessor.map(|index| index.root_sha256.clone()),
        expected_new_member_root,
        new_members: members.to_vec(),
        policy: policy.clone(),
    })
    .context("plan destination-specific physical objects")
}

fn new_physical_members(
    current: &[LogicalMemberRecord],
    predecessor: Option<&LogicalIndex>,
) -> Result<Vec<LogicalMemberRecord>> {
    let Some(predecessor) = predecessor else {
        return Ok(current.to_vec());
    };
    let predecessor = read_logical_members(predecessor)
        .context("read predecessor logical members")?
        .into_iter()
        .map(|member| (member.logical_member_id.clone(), member))
        .collect::<BTreeMap<_, _>>();
    let mut new_members = Vec::new();
    for member in current {
        if let Some(existing) = predecessor.get(&member.logical_member_id) {
            ensure!(
                existing == member,
                "current generation mutated predecessor member {:?}",
                member.logical_member_id
            );
        } else {
            new_members.push(member.clone());
        }
    }
    ensure!(
        predecessor.len().checked_add(new_members.len()) == Some(current.len())
            && !new_members.is_empty(),
        "current generation is not a strict append-only predecessor successor"
    );
    Ok(new_members)
}

fn load_predecessor_state(
    state_root: &Path,
    authority: &ProductionBundleAuthority,
) -> Result<LoadedPredecessor> {
    validate_root(state_root, false, "predecessor state")?;
    let expected = authority
        .predecessor
        .as_ref()
        .context("incremental authority omitted its predecessor binding")?;
    let (binding, binding_body, _) = read_json::<AcceptedPredecessorReplica>(
        &state_root.join("binding.json"),
        MAX_AUTHORITY_BYTES,
        "predecessor binding",
    )?;
    ensure!(
        binding == *expected && serde_json::to_vec(&binding)? == binding_body,
        "predecessor state binding is non-canonical or not control-plane accepted"
    );
    let content_body = read_regular_body(
        &state_root.join("content-authority.json"),
        u64::try_from(MAXIMUM_REPLICA_CONTENT_AUTHORITY_BYTES)?,
        "predecessor content authority",
    )?;
    let content = decode_replica_content_authority(&binding, &content_body)
        .context("decode flattened predecessor content authority")?;
    let logical = load_logical_index_directory(&state_root.join("logical"))?;
    let replica = load_replica_index_directory(&state_root.join("replica"))?;
    ensure!(
        logical.root_sha256 == binding.logical_root_sha256
            && replica.root_sha256 == binding.replica_root_sha256
            && replica.root.logical_root_sha256 == logical.root_sha256
            && replica.root.remote_identity_root == binding.remote_identity_root
            && replica.root.member_count == binding.member_count
            && replica.root.total_logical_bytes == binding.total_logical_bytes
            && replica.root.content_object_count == binding.content_object_count
            && replica.root.total_stored_bytes == binding.total_stored_bytes,
        "predecessor cache indexes disagree with the accepted binding"
    );
    Ok(LoadedPredecessor {
        binding,
        logical,
        replica,
        content,
    })
}

fn load_logical_index_directory(directory: &Path) -> Result<LogicalIndex> {
    validate_root(directory, false, "predecessor logical index")?;
    let root_body = read_regular_body(
        &directory.join("root.json"),
        MAX_INDEX_OBJECT_BYTES,
        "predecessor logical root",
    )?;
    let root =
        decode_logical_index_root(root_body.clone()).context("decode predecessor logical root")?;
    let page_bodies = root
        .root
        .pages
        .iter()
        .map(|page| {
            read_regular_body(
                &directory
                    .join("pages")
                    .join(format!("{}.json", page.page_sha256)),
                MAX_INDEX_OBJECT_BYTES,
                "predecessor logical page",
            )
        })
        .collect::<Result<Vec<_>>>()?;
    let pages = page_bodies
        .iter()
        .cloned()
        .map(|body| decode_logical_manifest_list_page(&root, body))
        .collect::<Result<Vec<_>, _>>()
        .context("decode predecessor logical pages")?;
    let mut shards = BTreeMap::new();
    for descriptor in pages.iter().flat_map(|page| &page.page.shards) {
        shards
            .entry(descriptor.stored_sha256.clone())
            .or_insert_with(|| {
                directory
                    .join("shards")
                    .join(format!("{}.jsonl.zst", descriptor.stored_sha256))
            });
    }
    let shard_bodies = shards
        .values()
        .map(|path| read_regular_body(path, MAX_INDEX_OBJECT_BYTES, "predecessor logical shard"))
        .collect::<Result<Vec<_>>>()?;
    decode_logical_index(root_body, page_bodies, shard_bodies)
        .context("decode complete predecessor logical index")
}

fn load_replica_index_directory(directory: &Path) -> Result<ReplicaIndex> {
    validate_root(directory, false, "predecessor replica index")?;
    let root_body = read_regular_body(
        &directory.join("root.json"),
        MAX_INDEX_OBJECT_BYTES,
        "predecessor replica root",
    )?;
    let root =
        decode_replica_index_root(root_body.clone()).context("decode predecessor replica root")?;
    let page_bodies = root
        .root
        .pages
        .iter()
        .map(|page| {
            read_regular_body(
                &directory
                    .join("pages")
                    .join(format!("{}.json", page.page_sha256)),
                MAX_INDEX_OBJECT_BYTES,
                "predecessor replica page",
            )
        })
        .collect::<Result<Vec<_>>>()?;
    let pages = page_bodies
        .iter()
        .cloned()
        .map(|body| decode_replica_manifest_list_page(&root, body))
        .collect::<Result<Vec<_>, _>>()
        .context("decode predecessor replica pages")?;
    let mut shards = BTreeMap::new();
    for descriptor in pages.iter().flat_map(|page| &page.page.shards) {
        shards
            .entry(descriptor.stored_sha256.clone())
            .or_insert_with(|| {
                directory
                    .join("shards")
                    .join(format!("{}.jsonl.zst", descriptor.stored_sha256))
            });
    }
    let shard_bodies = shards
        .values()
        .map(|path| read_regular_body(path, MAX_INDEX_OBJECT_BYTES, "predecessor replica shard"))
        .collect::<Result<Vec<_>>>()?;
    decode_replica_index(root_body, page_bodies, shard_bodies)
        .context("decode complete predecessor replica index")
}

fn persist_predecessor_bundle(bundle_root: &Path, predecessor: &LoadedPredecessor) -> Result<()> {
    let root = bundle_root.join("predecessor");
    fs::create_dir(&root).context("create bundle predecessor directory")?;
    write_new(
        &root.join("content-authority.json"),
        &predecessor.content.body,
    )?;
    persist_logical_index_directory(&root.join("logical"), &predecessor.logical)?;
    persist_replica_index_directory(&root.join("replica"), &predecessor.replica)?;
    sync_directory(&root)
}

fn persist_logical_index_directory(directory: &Path, index: &LogicalIndex) -> Result<()> {
    let pages = directory.join("pages");
    let shards = directory.join("shards");
    fs::create_dir_all(&pages)?;
    fs::create_dir(&shards)?;
    write_new(&directory.join("root.json"), &index.root_body)?;
    for page in &index.pages {
        write_new(
            &pages.join(format!("{}.json", page.descriptor.page_sha256)),
            &page.body,
        )?;
    }
    for shard in &index.shards {
        write_new(
            &shards.join(format!("{}.jsonl.zst", shard.descriptor.stored_sha256)),
            &shard.stored_body,
        )?;
    }
    sync_directory(&pages)?;
    sync_directory(&shards)?;
    sync_directory(directory)
}

fn persist_replica_index_directory(directory: &Path, index: &ReplicaIndex) -> Result<()> {
    let pages = directory.join("pages");
    let shards = directory.join("shards");
    fs::create_dir_all(&pages)?;
    fs::create_dir(&shards)?;
    write_new(&directory.join("root.json"), &index.root_body)?;
    for page in &index.pages {
        write_new(
            &pages.join(format!("{}.json", page.descriptor.page_sha256)),
            &page.body,
        )?;
    }
    for shard in &index.shards {
        write_new(
            &shards.join(format!("{}.jsonl.zst", shard.descriptor.stored_sha256)),
            &shard.stored_body,
        )?;
    }
    sync_directory(&pages)?;
    sync_directory(&shards)?;
    sync_directory(directory)
}

fn bind_source_paths(
    manifest: &GenerationManifest,
    members: &[LogicalMemberRecord],
) -> Result<BTreeMap<String, String>> {
    let artifacts = manifest
        .artifacts
        .iter()
        .map(|artifact| (artifact.relative_path.as_str(), artifact))
        .collect::<BTreeMap<_, _>>();
    ensure!(
        artifacts.len() == manifest.artifacts.len(),
        "generation manifest contains duplicate paths"
    );
    let mut paths = BTreeMap::new();
    for member in members {
        let artifact = artifacts
            .get(member.logical_path.as_str())
            .with_context(|| {
                format!(
                    "logical member {:?} has no source path",
                    member.logical_member_id
                )
            })?;
        ensure!(
            artifact.bytes == member.bytes && artifact.sha256 == member.sha256,
            "logical member {:?} disagrees with its source manifest entry",
            member.logical_member_id
        );
        ensure!(
            paths
                .insert(
                    member.logical_member_id.clone(),
                    member.logical_path.clone()
                )
                .is_none(),
            "duplicate logical member identity in source binding"
        );
    }
    ensure!(
        paths.len() == manifest.artifacts.len(),
        "source manifest and logical index do not have exact membership"
    );
    Ok(paths)
}

fn seal_data_objects(
    staging_dir: &Path,
    source_root: &Path,
    source_paths: &BTreeMap<String, String>,
    logical_members: &[LogicalMemberRecord],
    physical: &PhysicalPlanArtifact,
) -> Result<(
    Vec<PreparedDataObject>,
    BTreeMap<ObjectKey, LocalObjectBody>,
)> {
    let records = logical_members
        .iter()
        .map(|member| (member.logical_member_id.as_str(), member))
        .collect::<BTreeMap<_, _>>();
    let mut prepared = Vec::new();
    let mut bodies = BTreeMap::new();

    for pack in &physical.plan.packs {
        let path = staging_dir.join(format!("pack-{}.blob", pack.pack_plan_digest));
        let mut output = create_new(&path)?;
        let receipt = write_pack(&mut output, pack, |member| {
            let relative_path = source_paths.get(&member.logical_member_id).ok_or_else(|| {
                PackError::Source("planned member has no bound source".to_owned())
            })?;
            open_source_file(source_root, relative_path, member.length)
                .map_err(|error| PackError::Source(error.to_string()))
        })
        .with_context(|| format!("seal physical pack {}", pack.pack_plan_digest))?;
        output.sync_all().context("fsync sealed physical pack")?;
        insert_body(
            &mut bodies,
            (
                ContentObjectKind::Pack,
                receipt.pack_plan_digest().to_owned(),
            ),
            LocalObjectBody::Staged(path),
        )?;
        prepared.push(PreparedDataObject::Pack(receipt));
    }

    let mut extents_by_member = BTreeMap::<String, Vec<_>>::new();
    for extent in &physical.plan.extent_objects {
        extents_by_member
            .entry(extent.logical_member_id.clone())
            .or_default()
            .push(extent.clone());
    }
    for (logical_member_id, mut extents) in extents_by_member {
        extents.sort_by_key(|extent| extent.ordinal);
        let record = records
            .get(logical_member_id.as_str())
            .with_context(|| format!("extent member {logical_member_id:?} is absent"))?;
        let relative_path = source_paths
            .get(&logical_member_id)
            .with_context(|| format!("extent member {logical_member_id:?} has no source"))?;
        let mut source = open_source_file(source_root, relative_path, record.bytes)?;
        let paths = extents
            .iter()
            .map(|extent| staging_dir.join(format!("extent-{}.blob", extent.extent_plan_digest)))
            .collect::<Vec<_>>();
        let mut outputs = paths
            .iter()
            .map(|path| create_new(path))
            .collect::<Result<Vec<_>>>()?;
        let receipts = write_extent_set(&mut outputs, &extents, record, &mut source)
            .with_context(|| format!("seal complete extent set for {logical_member_id:?}"))?;
        for output in &outputs {
            output.sync_all().context("fsync sealed extent")?;
        }
        for (receipt, path) in receipts.into_iter().zip(paths) {
            insert_body(
                &mut bodies,
                (
                    ContentObjectKind::Extent,
                    receipt.extent_plan_digest().to_owned(),
                ),
                LocalObjectBody::Staged(path),
            )?;
            prepared.push(PreparedDataObject::Extent(receipt));
        }
    }
    sync_directory(staging_dir)?;
    Ok((prepared, bodies))
}

fn add_index_bodies(
    bodies: &mut BTreeMap<ObjectKey, LocalObjectBody>,
    logical: &LogicalIndex,
    physical: &PhysicalPlanArtifact,
) -> Result<()> {
    for shard in &logical.shards {
        insert_body(
            bodies,
            (
                ContentObjectKind::LogicalManifest,
                shard.descriptor.stored_sha256.clone(),
            ),
            LocalObjectBody::Memory(shard.stored_body.clone()),
        )?;
    }
    for page in &logical.pages {
        insert_body(
            bodies,
            (
                ContentObjectKind::LogicalList,
                format!("page-{:010}", page.page.sequence),
            ),
            LocalObjectBody::Memory(page.body.clone()),
        )?;
    }
    insert_body(
        bodies,
        (ContentObjectKind::LogicalRoot, "logical-root".to_owned()),
        LocalObjectBody::Memory(logical.root_body.clone()),
    )?;
    insert_body(
        bodies,
        (ContentObjectKind::PhysicalPlan, "physical-plan".to_owned()),
        LocalObjectBody::Memory(physical.body.clone()),
    )?;
    Ok(())
}

fn materialize_bundle_objects(
    contract: &carrack_backup_contract::ReplicaContentPlanArtifact,
    objects_dir: &Path,
    source_root: &Path,
    manifest: &GenerationManifest,
    local_bodies: &mut BTreeMap<ObjectKey, LocalObjectBody>,
) -> Result<Vec<BundleObjectSource>> {
    let mut sources = Vec::with_capacity(contract.plan.content_objects.len());
    for (sequence, object) in contract.plan.content_objects.iter().enumerate() {
        if object.kind == ContentObjectKind::Standalone {
            let relative_path =
                select_standalone_source(manifest, &object.stored_sha256, object.stored_bytes)?;
            verify_source_file(
                source_root,
                &relative_path,
                object.stored_bytes,
                &object.stored_sha256,
            )?;
            sources.push(BundleObjectSource::SnapshotFile { relative_path });
            continue;
        }
        let key = (object.kind, object.plan_identity.clone());
        let body = local_bodies
            .remove(&key)
            .with_context(|| format!("content plan object {key:?} has no sealed local body"))?;
        let relative_path = format!("objects/{sequence:010}.blob");
        let destination = objects_dir.join(format!("{sequence:010}.blob"));
        match body {
            LocalObjectBody::Memory(body) => {
                ensure_exact_body(&body, object.stored_bytes, &object.stored_sha256)?;
                write_new(&destination, &body)?;
            }
            LocalObjectBody::Staged(path) => {
                let metadata = fs::symlink_metadata(&path)
                    .with_context(|| format!("inspect sealed object {}", path.display()))?;
                ensure!(
                    metadata.file_type().is_file()
                        && !metadata.file_type().is_symlink()
                        && metadata.len() == object.stored_bytes,
                    "sealed generated object changed before publication"
                );
                fs::rename(&path, &destination)
                    .with_context(|| format!("publish sealed object {}", destination.display()))?;
            }
        }
        sources.push(BundleObjectSource::BundleFile { relative_path });
    }
    Ok(sources)
}

fn select_standalone_source(
    manifest: &GenerationManifest,
    stored_sha256: &str,
    stored_bytes: u64,
) -> Result<String> {
    manifest
        .artifacts
        .iter()
        .filter(|artifact| artifact.sha256 == stored_sha256 && artifact.bytes == stored_bytes)
        .map(|artifact| artifact.relative_path.clone())
        .min()
        .context("standalone object has no exact source-manifest member")
}

fn insert_body(
    bodies: &mut BTreeMap<ObjectKey, LocalObjectBody>,
    key: ObjectKey,
    body: LocalObjectBody,
) -> Result<()> {
    ensure!(
        bodies.insert(key, body).is_none(),
        "duplicate generated bundle object identity"
    );
    Ok(())
}

fn verify_source_file(
    root: &Path,
    relative_path: &str,
    expected_bytes: u64,
    expected_sha256: &str,
) -> Result<()> {
    let mut file = open_source_file(root, relative_path, expected_bytes)?;
    let mut hasher = Sha256::new();
    let mut observed = 0_u64;
    let mut buffer = vec![0_u8; STREAM_BUFFER_BYTES];
    loop {
        let read = file
            .read(&mut buffer)
            .with_context(|| format!("read standalone source {relative_path:?}"))?;
        if read == 0 {
            break;
        }
        observed = observed
            .checked_add(u64::try_from(read).context("source read length conversion")?)
            .context("source byte count overflow")?;
        hasher.update(&buffer[..read]);
    }
    ensure!(
        observed == expected_bytes && hex::encode(hasher.finalize()) == expected_sha256,
        "standalone source {relative_path:?} changed from the accepted manifest"
    );
    Ok(())
}

fn open_source_file(root: &Path, relative_path: &str, expected_bytes: u64) -> Result<File> {
    validate_relative_path(relative_path)?;
    let mut path = root.to_path_buf();
    let segments = relative_path.split('/').collect::<Vec<_>>();
    for (index, segment) in segments.iter().enumerate() {
        path.push(segment);
        let metadata = fs::symlink_metadata(&path)
            .with_context(|| format!("inspect source component {}", path.display()))?;
        if index + 1 == segments.len() {
            ensure!(
                metadata.file_type().is_file()
                    && !metadata.file_type().is_symlink()
                    && metadata.len() == expected_bytes,
                "source {relative_path:?} must be an exact regular non-symlink file"
            );
            let file = File::open(&path)
                .with_context(|| format!("open source member {}", path.display()))?;
            let opened = file.metadata().context("inspect opened source member")?;
            ensure!(
                opened.is_file() && opened.len() == metadata.len(),
                "source {relative_path:?} changed while opening"
            );
            #[cfg(unix)]
            ensure!(
                opened.dev() == metadata.dev() && opened.ino() == metadata.ino(),
                "source {relative_path:?} was replaced while opening"
            );
            return Ok(file);
        }
        ensure!(
            metadata.file_type().is_dir() && !metadata.file_type().is_symlink(),
            "source path {relative_path:?} crosses a non-directory or symlink"
        );
    }
    bail!("source path must contain at least one component")
}

fn validate_relative_path(path: &str) -> Result<()> {
    ensure!(
        !path.is_empty()
            && path.len() <= 4_096
            && !path.starts_with('/')
            && !path.ends_with('/')
            && !path.contains('\\')
            && !path.chars().any(char::is_control)
            && path
                .split('/')
                .all(|segment| !segment.is_empty() && segment != "." && segment != ".."),
        "source path is not a safe portable relative path"
    );
    Ok(())
}

fn validate_root(path: &Path, create: bool, description: &str) -> Result<()> {
    ensure!(path.is_absolute(), "{description} root must be absolute");
    if create {
        fs::create_dir_all(path)
            .with_context(|| format!("create {description} root {}", path.display()))?;
    }
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("inspect {description} root {}", path.display()))?;
    ensure!(
        metadata.file_type().is_dir() && !metadata.file_type().is_symlink(),
        "{description} root must be a non-symlink directory"
    );
    Ok(())
}

fn read_json<T: DeserializeOwned>(
    path: &Path,
    maximum_bytes: u64,
    description: &str,
) -> Result<(T, Vec<u8>, String)> {
    let body = read_regular_body(path, maximum_bytes, description)?;
    let value =
        serde_json::from_slice(&body).with_context(|| format!("decode exact {description}"))?;
    let digest = sha256(&body);
    Ok((value, body, digest))
}

fn read_regular_body(path: &Path, maximum_bytes: u64, description: &str) -> Result<Vec<u8>> {
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("inspect {description} {}", path.display()))?;
    ensure!(
        metadata.file_type().is_file()
            && !metadata.file_type().is_symlink()
            && metadata.len() > 0
            && metadata.len() <= maximum_bytes,
        "{description} must be a bounded regular non-symlink file"
    );
    let mut file =
        File::open(path).with_context(|| format!("open {description} {}", path.display()))?;
    let opened = file
        .metadata()
        .context("inspect opened bounded JSON file")?;
    #[cfg(unix)]
    ensure!(
        opened.dev() == metadata.dev() && opened.ino() == metadata.ino(),
        "{description} changed while opening"
    );
    let mut body = Vec::new();
    std::io::Read::by_ref(&mut file)
        .take(maximum_bytes + 1)
        .read_to_end(&mut body)
        .with_context(|| format!("read {description} {}", path.display()))?;
    ensure!(
        u64::try_from(body.len()).context("bounded JSON length conversion")? == metadata.len()
            && file.metadata()?.len() == metadata.len(),
        "{description} changed while reading"
    );
    Ok(body)
}

fn ensure_exact_body(body: &[u8], expected_bytes: u64, expected_sha256: &str) -> Result<()> {
    ensure!(
        u64::try_from(body.len()).context("object body length conversion")? == expected_bytes
            && sha256(body) == expected_sha256,
        "generated metadata body disagrees with the exact content plan"
    );
    Ok(())
}

fn create_new(path: &Path) -> Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("create immutable bundle object {}", path.display()))
}

fn write_new(path: &Path, body: &[u8]) -> Result<()> {
    let mut file = create_new(path)?;
    file.write_all(body)
        .with_context(|| format!("write immutable bundle artifact {}", path.display()))?;
    file.sync_all()
        .with_context(|| format!("fsync immutable bundle artifact {}", path.display()))
}

fn sync_directory(path: &Path) -> Result<()> {
    File::open(path)
        .with_context(|| format!("open bundle directory {}", path.display()))?
        .sync_all()
        .with_context(|| format!("fsync bundle directory {}", path.display()))
}

fn sha256(body: &[u8]) -> String {
    hex::encode(Sha256::digest(body))
}

#[cfg(test)]
mod tests {
    use super::{
        AUTHORITY_SCHEMA, PrepareBundleOptions, ProductionBundleAuthority, build_hyperliquid_index,
        run, sha256,
    };
    use carrack_backup_contract::{
        BACKUP_SET_BINDING_SCHEMA, BackupSetBinding, BundleObjectSource, DestinationBinding,
        GENERIC_DESTINATION_BINDING_SCHEMA, ObjectVerificationLevel, VerificationPolicy,
        decode_production_bundle_manifest, decode_replica_content_plan,
    };
    use carrack_backup_pack::{DestinationCapabilities, PhysicalPlanPolicy};
    use carrack_cloud_drive_aliyun::production_recovery_profile;
    use carrack_core::generation::{
        GenerationArtifact, GenerationManifest, GenerationStatus, GenerationVerification,
        MANIFEST_SCHEMA,
    };
    use carrack_transfer_contract::{
        STORAGE_POOL_BINDING_SCHEMA, StoragePoolBinding, TRANSFER_ENDPOINT_BINDING_SCHEMA,
        TransferEndpointBinding,
    };
    use std::fs;

    fn artifact(market: &str, body: &[u8]) -> GenerationArtifact {
        GenerationArtifact {
            dataset: "hyperliquid_all_dex_perp_orderbook_1m".to_owned(),
            relative_path: format!(
                "hydromancer-reservoir/by_dex/xyz/orderbook/1m/perps/date=2026-08-01/{market}.parquet"
            ),
            format: "parquet".to_owned(),
            schema_id: "hydromancer-hyperliquid-perp-orderbook-1m/v1".to_owned(),
            event_start: "2026-08-01T00:00:00Z".to_owned(),
            event_end: "2026-08-02T00:00:00Z".to_owned(),
            bytes: u64::try_from(body.len()).expect("fixture body length"),
            sha256: sha256(body),
        }
    }

    fn manifest(artifacts: Vec<GenerationArtifact>) -> GenerationManifest {
        GenerationManifest {
            schema: MANIFEST_SCHEMA.to_owned(),
            generation_id: "production-bundle-fixture".to_owned(),
            provider: "hyperliquid".to_owned(),
            status: GenerationStatus::Qualified,
            code_revision: "0".repeat(40),
            code_dirty: false,
            knowledge_cutoff: "2026-08-02T00:00:00Z".to_owned(),
            verification: GenerationVerification {
                digest_algorithm: "sha256".to_owned(),
                artifact_count: u64::try_from(artifacts.len()).expect("artifact count"),
                total_bytes: artifacts.iter().map(|artifact| artifact.bytes).sum(),
            },
            artifacts,
        }
    }

    fn authority(manifest: &GenerationManifest, manifest_body: &[u8]) -> ProductionBundleAuthority {
        let index = build_hyperliquid_index(manifest, None).expect("fixture logical index");
        let profile = production_recovery_profile();
        let driver = profile.driver.clone();
        let driver_digest = driver.digest().expect("driver digest");
        let pool = StoragePoolBinding {
            schema: STORAGE_POOL_BINDING_SCHEMA.to_owned(),
            pool_id: "aliyun-primary".to_owned(),
            driver_kind: driver.driver_kind.clone(),
            driver_version: driver.driver_version.clone(),
            capability_generation: driver.capability_generation.clone(),
            capability_digest_sha256: driver_digest.clone(),
            namespace_prefix: "Carrack/destinations/aliyun-primary".to_owned(),
            credential_reference: "systemd-credential/aliyun-vault-key".to_owned(),
            failure_domain: "aliyun-account-primary".to_owned(),
            payload_route: driver.payload_route,
        };
        let endpoint = TransferEndpointBinding {
            schema: TRANSFER_ENDPOINT_BINDING_SCHEMA.to_owned(),
            endpoint_id: "aliyun-primary".to_owned(),
            endpoint_generation: "aliyun-generation-v1".to_owned(),
            driver: driver.clone(),
            driver_descriptor_sha256: driver_digest.clone(),
            pool_binding_sha256: pool.digest().expect("pool digest"),
            pool,
            driver_profile_sha256: profile.digest().expect("profile digest"),
        };
        let capability_digest = "d".repeat(64);
        let mut physical_policy = PhysicalPlanPolicy::range_aware_v5(DestinationCapabilities {
            generation: driver.capability_generation,
            capability_digest: driver_digest,
            maximum_object_bytes: driver.limits.maximum_object_bytes,
            exact_range_reads: true,
            maximum_range_bytes: Some(driver.limits.maximum_range_bytes),
        });
        physical_policy.target_pack_bytes = 1024 * 1024;
        physical_policy.maximum_pack_bytes = 1024 * 1024;
        physical_policy.standalone_threshold_bytes = 15_000;
        ProductionBundleAuthority {
            schema: AUTHORITY_SCHEMA.to_owned(),
            backup_set: BackupSetBinding {
                schema: BACKUP_SET_BINDING_SCHEMA.to_owned(),
                backup_set_id: manifest.generation_id.clone(),
                materialization_receipt_id: "materialization-fixture".to_owned(),
                zfs_snapshot_guid: "123456789".to_owned(),
                accepted_member_manifest_sha256: sha256(manifest_body),
                source_membership_root: index.root.source_membership_root.clone(),
                layout_registry_root: index.root.layout_registry_root.clone(),
                logical_index_root_sha256: index.root_sha256,
                member_count: index.root.member_count,
                total_logical_bytes: index.root.total_logical_bytes,
            },
            destination: DestinationBinding {
                schema: GENERIC_DESTINATION_BINDING_SCHEMA.to_owned(),
                destination_id: "aliyun-primary".to_owned(),
                destination_generation: "aliyun-generation-v1".to_owned(),
                adapter_kind: "aliyun-drive-open".to_owned(),
                adapter_version: "aliyun-open/v1".to_owned(),
                account_identity_digest: "a".repeat(64),
                root_identity_digest: "b".repeat(64),
                capability_digest,
                transfer_endpoint: Some(endpoint),
            },
            physical_policy,
            verification: VerificationPolicy {
                content_level: ObjectVerificationLevel::FullReadback,
                restore_drill_required: false,
                policy_revision: "aliyun-initial-full-readback/v1".to_owned(),
            },
            predecessor: None,
        }
    }

    #[test]
    fn production_bundle_keeps_large_source_zero_copy_and_seals_real_usage_pack() {
        let temp = tempfile::tempdir().expect("temporary directory");
        let source_root = temp.path().join("snapshot");
        let output_root = temp.path().join("bundles");
        fs::create_dir(&source_root).expect("source root");
        let bodies = [
            ("AAA", vec![b'a'; 10_000]),
            ("BBB", vec![b'b'; 11_000]),
            ("CCC", vec![b'c'; 20_000]),
        ];
        let artifacts = bodies
            .iter()
            .map(|(market, body)| artifact(market, body))
            .collect::<Vec<_>>();
        for (artifact, (_, body)) in artifacts.iter().zip(&bodies) {
            let path = source_root.join(&artifact.relative_path);
            fs::create_dir_all(path.parent().expect("source parent")).expect("source parents");
            fs::write(path, body).expect("source body");
        }
        let manifest = manifest(artifacts);
        let manifest_body = serde_json::to_vec_pretty(&manifest).expect("manifest body");
        let manifest_path = temp.path().join("manifest.json");
        fs::write(&manifest_path, &manifest_body).expect("manifest file");
        let authority_path = temp.path().join("authority.json");
        fs::write(
            &authority_path,
            serde_json::to_vec_pretty(&authority(&manifest, &manifest_body))
                .expect("authority body"),
        )
        .expect("authority file");

        let bundle_path = run(&PrepareBundleOptions {
            manifest: manifest_path,
            source_root,
            authority: authority_path,
            predecessor_state: None,
            output_root,
        })
        .expect("production bundle");
        let contract = decode_replica_content_plan(
            &fs::read(bundle_path.join("contract.json")).expect("contract body"),
        )
        .expect("strict contract");
        let bundle = decode_production_bundle_manifest(
            &contract,
            &fs::read(bundle_path.join("bundle.json")).expect("bundle body"),
        )
        .expect("strict bundle");
        assert!(
            bundle
                .manifest
                .objects
                .iter()
                .any(|object| matches!(object.source, BundleObjectSource::SnapshotFile { .. }))
        );
        assert!(
            contract
                .plan
                .content_objects
                .iter()
                .any(|object| object.kind == carrack_backup_contract::ContentObjectKind::Pack)
        );
        assert!(bundle_path.join("COMPLETE.json").is_file());
    }

    #[test]
    fn production_bundle_fails_if_the_snapshot_drifted() {
        let temp = tempfile::tempdir().expect("temporary directory");
        let source_root = temp.path().join("snapshot");
        fs::create_dir(&source_root).expect("source root");
        let body = vec![b'a'; 20_000];
        let artifact = artifact("AAA", &body);
        let path = source_root.join(&artifact.relative_path);
        fs::create_dir_all(path.parent().expect("source parent")).expect("source parents");
        fs::write(&path, &body).expect("source body");
        let manifest = manifest(vec![artifact]);
        let manifest_body = serde_json::to_vec_pretty(&manifest).expect("manifest body");
        let manifest_path = temp.path().join("manifest.json");
        fs::write(&manifest_path, &manifest_body).expect("manifest file");
        let authority_path = temp.path().join("authority.json");
        fs::write(
            &authority_path,
            serde_json::to_vec_pretty(&authority(&manifest, &manifest_body))
                .expect("authority body"),
        )
        .expect("authority file");
        let mut drifted = body;
        drifted[0] = b'z';
        fs::write(path, drifted).expect("drift source");

        assert!(
            run(&PrepareBundleOptions {
                manifest: manifest_path,
                source_root,
                authority: authority_path,
                predecessor_state: None,
                output_root: temp.path().join("bundles"),
            })
            .is_err()
        );
    }
}
