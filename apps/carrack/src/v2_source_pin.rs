//! Assigned shadow-source custody, independent of staging or recorder
//! retention. Only a held immutable snapshot of exact accepted raw bytes
//! is supported initially. No snapshot/hold release, V1 mutation, replay
//! fetch, or staging/deletion authorization is implemented here.
//!
//! A pin is metadata only. The selected-work lane supplies the exact
//! enrollment/intake and independently pinned digests. The runner may not
//! discover authority from a directory or from a previous local pin.

#![allow(
    dead_code,
    reason = "P2-08/P2-09 consume these assigned-work and reconstruction interfaces"
)]

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use anyhow::{Context as _, Result, ensure};
use carrack_backup_contract::dataset_policy::{
    Replayability, ShadowArchiveIdentity, ShadowSourceIdentity,
};
use carrack_backup_index::{LOGICAL_MEMBER_SCHEMA, LogicalMemberRecord};
use carrack_backup_pack::{
    canonical_physical_root_slug,
    recovery_v2::{MAX_D1_SAFE_INTEGER, canonical_json_bytes, canonical_sha256, sha256_bytes},
};
use carrack_cf_data_plane::auth::valid_safe_id;
use hyperliquid_provider::realtime_backup_layout::{
    AcceptedBatch, AcceptedPair, PendingMember, RawStreamScope, RawWindowPlan, plan_window,
};
use rustix::fs::{CWD, Mode, OFlags, StatVfsMountFlags, openat};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::v2_generation::{valid_digest, write_line};
use crate::v2_operator::{CANARY, owner_private_directory};
use crate::v2_pack::{MIB, open_regular, portable_path};
use crate::v2_work_gate::WorkGate;

const PIN_SCHEMA: &str = "carrack-v2-shadow-source-pin/v1";
const WINDOW_PIN_SCHEMA: &str = "carrack-v2-shadow-window-pin/v1";
const MAX_PIN_BYTES: u64 = 64 * MIB;
/// D1-exact sentinel for the lifetime of the archive (not a TTL for cleanup).
pub(crate) const ARCHIVE_LIFETIME_MS: u64 = MAX_D1_SAFE_INTEGER;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct SourceScope {
    pub(crate) enrollment_id: String,
    pub(crate) identity: ShadowArchiveIdentity,
    pub(crate) source: ShadowSourceIdentity,
    pub(crate) layout_spec_ref: String,
}

impl SourceScope {
    pub(crate) fn raw_scope(&self) -> RawStreamScope {
        RawStreamScope {
            source_dataset_id: self.source.identity.dataset_id.clone(),
            stream_id: self.source.stream_id.clone(),
            layout_spec_ref: self.layout_spec_ref.clone(),
        }
    }

    pub(crate) fn validate(&self) -> Result<()> {
        let shadow = &self.identity;
        let source = &self.source.identity;
        let shadow_ids = [
            &shadow.dataset_id,
            &shadow.archive_id,
            &shadow.physical_root_slug,
        ];
        let source_ids = [
            &source.dataset_id,
            &source.archive_id,
            &source.physical_root_slug,
        ];
        self.raw_scope().validate()?;
        ensure!(
            valid_safe_id(&self.enrollment_id, 128)
                && shadow_ids
                    .iter()
                    .chain(source_ids.iter())
                    .all(|id| valid_safe_id(id, 128))
                && shadow.dataset_id == shadow.archive_id
                && shadow.archive_id != CANARY
                && canonical_physical_root_slug(&shadow.archive_id)? == shadow.physical_root_slug
                && shadow_ids.iter().all(|id| !source_ids.contains(id))
                && self.source.replayability != Replayability::DerivedRecomputable,
            "invalid or ambiguously scoped shadow source enrollment"
        );
        Ok(())
    }

    /// A dedicated hold must be managed independently of the V1 source
    /// lifecycle. An unrelated snapshot or short-lived backup hold is not
    /// custody for this enrollment.
    pub(crate) fn hold_tag(&self) -> String {
        format!(
            "carrack-shadow-{}",
            sha256_bytes(self.enrollment_id.as_bytes())
        )
    }
}

/// Immutable local locator, separate from the live materializer tree.
/// The caller provides the same protected snapshot on replay, never a
/// "latest" snapshot or a directory of same-named files.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct SnapshotLocator {
    pub(crate) zfs_snapshot: String,
    pub(crate) zfs_snapshot_guid: String,
    pub(crate) hold_tag: String,
    /// Absolute mounted snapshot root, not a mutable symlink.
    pub(crate) root: PathBuf,
    /// Relative root containing V1 `<task>/attempt-<n>/<segment>`.
    pub(crate) task_root: String,
}

impl SnapshotLocator {
    fn validate(&self, scope: &SourceScope) -> Result<()> {
        let (dataset, name) = self
            .zfs_snapshot
            .split_once('@')
            .context("expected exact ZFS snapshot name")?;
        portable_path(dataset)?;
        ensure!(
            !dataset.starts_with('-')
                && dataset
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'.'))
                && valid_safe_id(name, 128)
                && !name.contains(':')
                && self
                    .zfs_snapshot_guid
                    .parse::<u64>()
                    .is_ok_and(|guid| guid > 0 && guid.to_string() == self.zfs_snapshot_guid)
                && self.hold_tag == scope.hold_tag()
                && self.root.is_absolute(),
            "invalid snapshot identity or missing enrollment-specific custody hold"
        );
        portable_path(&self.task_root)?;
        Ok(())
    }

    fn member_path(&self, pair: &AcceptedPair, segment: &str) -> Result<PathBuf> {
        let path = format!(
            "{}/{}/attempt-{}/{}",
            self.task_root, pair.batch_task_id, pair.materialization_attempt, segment
        );
        Ok(portable_path(&path)?.to_owned())
    }
}

fn observe(command: &str, args: &[&str]) -> Result<String> {
    // Read-only local metadata probes; never pass source bytes or service
    // credentials to a process. Bound a stalled filesystem administration
    // probe by the same small interval as the work gate.
    let path = std::env::var_os("PATH").context("missing local tool path")?;
    let output = Command::new("timeout")
        .env_clear()
        .env("PATH", path)
        .args(["--kill-after=1s", "3s", command])
        .args(args)
        .output()
        .context("probe immutable snapshot custody")?;
    ensure!(
        output.status.success() && output.stdout.len() <= 64 * 1024,
        "snapshot custody probe failed or exceeded its bound"
    );
    Ok(String::from_utf8(output.stdout)?)
}

fn verify_snapshot_metadata(
    locator: &SnapshotLocator,
    mount_fields: &[&str],
    guid: &str,
    holds: &str,
) -> Result<()> {
    ensure!(
        mount_fields == [locator.zfs_snapshot.as_str(), "zfs"]
            && guid.trim() == locator.zfs_snapshot_guid
            && holds.lines().any(|line| {
                let mut columns = line.split('\t');
                columns.next() == Some(locator.zfs_snapshot.as_str())
                    && columns.next() == Some(locator.hold_tag.as_str())
            }),
        "source is not the exact held ZFS snapshot"
    );
    Ok(())
}

struct Snapshot {
    root: File,
    #[cfg(test)]
    synthetic: bool,
}

impl Snapshot {
    fn open(locator: &SnapshotLocator) -> Result<Self> {
        ensure!(
            locator.root.canonicalize()? == locator.root,
            "snapshot root is not a canonical direct path"
        );
        let root = File::from(openat(
            CWD,
            &locator.root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        ensure!(
            rustix::fs::fstatvfs(&root)?
                .f_flag
                .contains(StatVfsMountFlags::RDONLY),
            "source snapshot mount is mutable"
        );
        let path = locator.root.to_str().context("non-UTF8 snapshot root")?;
        let mount = observe(
            "findmnt",
            &[
                "--noheadings",
                "--raw",
                "--output",
                "SOURCE,FSTYPE",
                "--target",
                path,
            ],
        )?;
        let fields: Vec<_> = mount.split_whitespace().collect();
        let guid = observe(
            "zfs",
            &[
                "get",
                "-H",
                "-p",
                "-o",
                "value",
                "guid",
                &locator.zfs_snapshot,
            ],
        )?;
        let holds = observe("zfs", &["holds", "-H", &locator.zfs_snapshot])?;
        verify_snapshot_metadata(locator, &fields, &guid, &holds)?;
        Ok(Self {
            root,
            #[cfg(test)]
            synthetic: false,
        })
    }

    fn open_member(&self, path: &Path) -> Result<File> {
        let file = open_regular(&self.root, path)?;
        ensure!(
            file.metadata()?.dev() == self.root.metadata()?.dev(),
            "source member crosses the pinned snapshot filesystem"
        );
        #[cfg(test)]
        if self.synthetic {
            return Ok(file);
        }
        ensure!(
            rustix::fs::fstatvfs(&file)?
                .f_flag
                .contains(StatVfsMountFlags::RDONLY),
            "pinned source member is mutable"
        );
        Ok(file)
    }

    fn recheck(&self, locator: &SnapshotLocator) -> Result<()> {
        #[cfg(test)]
        if self.synthetic {
            return Ok(());
        }
        let current = Self::open(locator)?;
        let original = self.root.metadata()?;
        let observed = current.root.metadata()?;
        ensure!(
            original.dev() == observed.dev() && original.ino() == observed.ino(),
            "pinned snapshot root changed during work"
        );
        Ok(())
    }
}

/// Exact M1 reservation wire projections (field order is significant for
/// the typed digest). Claim tokens can change on abandonment/re-reserve.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct WindowMember {
    pub(crate) intake_seq: u64,
    pub(crate) expected_claim_revision: u64,
    pub(crate) accepted_pair: AcceptedPair,
    pub(crate) source_pin_sha256_hex: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct FrozenWindow {
    pub(crate) source_manifest_sha256_hex: String,
    pub(crate) source_pin_sha256_hex: String,
    pub(crate) layout_spec_ref: String,
    pub(crate) encoder_revision: String,
    pub(crate) retained_until_ms: u64,
    pub(crate) members: Vec<WindowMember>,
}

impl FrozenWindow {
    /// Byte-for-byte M1 Control `FrozenWindow::pin_digest`. The member
    /// pins bind the exact custody/receipt/layout projection; the claim
    /// revision is deliberately not part of immutable source identity.
    pub(crate) fn pin_digest(&self) -> Result<String> {
        let pairs = self
            .members
            .iter()
            .map(|member| {
                (
                    member.intake_seq,
                    &member.accepted_pair,
                    &member.source_pin_sha256_hex,
                )
            })
            .collect::<Vec<_>>();
        Ok(canonical_sha256(&(
            WINDOW_PIN_SCHEMA,
            &self.source_manifest_sha256_hex,
            &self.layout_spec_ref,
            &self.encoder_revision,
            self.retained_until_ms,
            pairs,
        ))?)
    }

    pub(crate) fn with_current_claims(&self, selected: &[PendingMember]) -> Result<Self> {
        ensure!(
            selected.len() == self.members.len(),
            "current claims omit or add frozen members"
        );
        let mut current = self.clone();
        for (m, s) in current.members.iter_mut().zip(selected) {
            ensure!(
                m.intake_seq == s.intake_seq
                    && m.accepted_pair == s.accepted_pair
                    && s.expected_claim_revision <= MAX_D1_SAFE_INTEGER,
                "claim replay changed frozen intake {}",
                m.intake_seq
            );
            m.expected_claim_revision = s.expected_claim_revision;
        }
        Ok(current)
    }
}

/// Canonical, independently retained metadata preimage. The complete
/// materialization identity and upload set are necessary to re-evaluate
/// exact batch membership even after staging and V1 R2 copies are gone.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct SourcePin {
    schema: String,
    pub(crate) scope: SourceScope,
    pub(crate) locator: SnapshotLocator,
    pub(crate) packing_policy_sha256: String,
    pub(crate) encoder_revision: String,
    pub(crate) retained_until_ms: u64,
    pub(crate) selected: Vec<PendingMember>,
    pub(crate) batches: Vec<AcceptedBatch>,
}

fn read_pin(path: &Path, gate: &mut WorkGate) -> Result<SourcePin> {
    let mut bytes = Vec::new();
    gate.reader(open_regular(CWD, path)?)
        .take(MAX_PIN_BYTES + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_PIN_BYTES,
        "source pin exceeds its metadata ceiling"
    );
    Ok(carrack_backup_pack::recovery_v2::parse_canonical_json(
        &bytes,
    )?)
}

impl SourcePin {
    /// Initial pin input. `selected`/batch evidence must come from the
    /// authenticated immutable assigned-work spec, not locally inferred
    /// pending work. This function makes no Control mutation.
    pub(crate) fn new(
        scope: SourceScope,
        locator: SnapshotLocator,
        packing_policy_sha256: String,
        encoder_revision: String,
        retained_until_ms: u64,
        selected: Vec<PendingMember>,
        mut batches: Vec<AcceptedBatch>,
    ) -> Self {
        batches.sort_by(|a, b| a.materialization.task_id.cmp(&b.materialization.task_id));
        Self {
            schema: PIN_SCHEMA.into(),
            scope,
            locator,
            packing_policy_sha256,
            encoder_revision,
            retained_until_ms,
            selected,
            batches,
        }
    }

    fn derive(
        &self,
        expected_scope: &SourceScope,
        now_ms: u64,
    ) -> Result<(RawWindowPlan, Vec<LogicalMemberRecord>, FrozenWindow)> {
        ensure!(
            self.schema == PIN_SCHEMA && &self.scope == expected_scope,
            "source pin schema or enrollment mismatch"
        );
        self.scope.validate()?;
        self.locator.validate(&self.scope)?;
        ensure!(
            now_ms > 0
                && now_ms < self.retained_until_ms
                && self.retained_until_ms <= ARCHIVE_LIFETIME_MS
                && (self.scope.source.replayability != Replayability::UnreplayableRealtime
                    || self.retained_until_ms == ARCHIVE_LIFETIME_MS),
            "expired source pin or insufficient archive-lifetime custody"
        );
        ensure!(
            valid_digest(&self.packing_policy_sha256)
                && crate::v2_generation::valid_shadow_encoder_revision(&self.encoder_revision)
                && self
                    .batches
                    .windows(2)
                    .all(|b| b[0].materialization.task_id < b[1].materialization.task_id),
            "frozen source encoder, policy or batch evidence drift"
        );
        let plan = plan_window(&self.scope.raw_scope(), &self.selected, &self.batches)?;
        let records = manifest_records(&plan)?;
        let mut manifest = Vec::new();
        for r in &records {
            write_line(&mut manifest, r)?;
        }
        let source_manifest_sha256_hex = sha256_bytes(&manifest);
        let segment_root = canonical_sha256(&plan.segments)?;
        let members = plan
            .members
            .iter()
            .zip(&self.selected)
            .map(|(m, s)| -> Result<WindowMember> {
                // Includes locator, original receipt and descriptor, full
                // provider membership/layout roots and exact packing lineage.
                // The accepted pair transitively binds the full upload-set
                // and materialization identity, verified above.
                let digest = canonical_sha256(&(
                    "carrack-v2-shadow-member-pin/v1",
                    &self.scope,
                    &self.locator,
                    &self.packing_policy_sha256,
                    &self.encoder_revision,
                    &source_manifest_sha256_hex,
                    &plan.layout.member_root,
                    &plan.layout.record_root,
                    &segment_root,
                    m,
                ))?;
                Ok(WindowMember {
                    intake_seq: s.intake_seq,
                    expected_claim_revision: s.expected_claim_revision,
                    accepted_pair: s.accepted_pair.clone(),
                    source_pin_sha256_hex: digest,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let mut window = FrozenWindow {
            source_manifest_sha256_hex,
            source_pin_sha256_hex: String::new(),
            layout_spec_ref: self.scope.layout_spec_ref.clone(),
            encoder_revision: self.encoder_revision.clone(),
            retained_until_ms: self.retained_until_ms,
            members,
        };
        window.source_pin_sha256_hex = window.pin_digest()?;
        Ok((plan, records, window))
    }

    /// Verify a newly assigned source selection from independently
    /// protected custody. The returned pin may be submitted for reservation
    /// only after the caller durably persists it.
    pub(crate) fn pin_assigned(
        self,
        scope: &SourceScope,
        now_ms: u64,
        max_source_bytes: u64,
        gate: &mut WorkGate,
    ) -> Result<VerifiedWindow> {
        self.verify(scope, None, now_ms, max_source_bytes, gate)
    }

    /// Reopen an independently retained pin for stage/repair/signing.
    /// `expected_pin` is the exact Control source-pin digest, not a
    /// digest conveniently read from the local pin itself.
    pub(crate) fn reopen(
        path: &Path,
        scope: &SourceScope,
        expected_pin: &str,
        now_ms: u64,
        max_source_bytes: u64,
        gate: &mut WorkGate,
    ) -> Result<VerifiedWindow> {
        let parent = path
            .parent()
            .context("source pin needs a custody directory")?;
        owner_private_directory(parent)?;
        let pin = read_pin(path, gate)?;
        let mut verified = pin.verify(scope, Some(expected_pin), now_ms, max_source_bytes, gate)?;
        verified.custody_path = Some(path.canonicalize()?);
        Ok(verified)
    }

    fn verify(
        self,
        scope: &SourceScope,
        expected_pin: Option<&str>,
        now_ms: u64,
        max_source_bytes: u64,
        gate: &mut WorkGate,
    ) -> Result<VerifiedWindow> {
        gate.require_shadow()?;
        gate.checkpoint()?;
        let (plan, records, frozen) = self.derive(scope, now_ms)?;
        ensure!(
            expected_pin.is_none_or(|digest| digest == frozen.source_pin_sha256_hex),
            "independent frozen source pin digest mismatch"
        );
        // Probe only after all metadata and exact selection bindings pass.
        let snapshot = Snapshot::open(&self.locator)?;
        self.verify_bytes(
            &plan,
            records,
            frozen,
            snapshot,
            now_ms,
            max_source_bytes,
            gate,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "exact validated source and finite read authority"
    )]
    fn verify_bytes(
        self,
        plan: &RawWindowPlan,
        records: Vec<LogicalMemberRecord>,
        frozen: FrozenWindow,
        snapshot: Snapshot,
        now_ms: u64,
        max_source_bytes: u64,
        gate: &mut WorkGate,
    ) -> Result<VerifiedWindow> {
        let observed_at = Instant::now();
        ensure!(
            plan.layout.total_logical_bytes <= max_source_bytes
                && max_source_bytes <= MAX_D1_SAFE_INTEGER,
            "source window exceeds the assigned byte ceiling"
        );
        let mut paths = BTreeMap::new();
        for m in &plan.members {
            let path = self
                .locator
                .member_path(&m.accepted_pair, &m.receipt.segment)?;
            let mut file = snapshot
                .open_member(&path)
                .with_context(|| format!("missing pinned intake {}", m.intake_seq))?;
            let mut hash = Sha256::new();
            ensure!(
                file.metadata()?.len() == m.descriptor.bytes,
                "pinned intake {} length drift",
                m.intake_seq
            );
            let bytes = io::copy(
                &mut gate.reader(&mut file).take(m.descriptor.bytes + 1),
                &mut hash,
            )?;
            ensure!(
                bytes == m.descriptor.bytes
                    && hex::encode(hash.finalize()) == m.descriptor.sha256
                    && file.metadata()?.len() == bytes,
                "pinned intake {} SHA-256 or length drift",
                m.intake_seq
            );
            ensure!(
                paths
                    .insert(m.descriptor.logical_member_id.clone(), path)
                    .is_none(),
                "ambiguous pinned member {}",
                m.intake_seq
            );
        }
        let verified = VerifiedWindow {
            pin: self,
            frozen,
            records,
            paths,
            snapshot,
            observed_at_ms: now_ms,
            observed_at,
            custody_path: None,
        };
        verified.recheck(gate)?;
        Ok(verified)
    }

    #[cfg(test)]
    pub(crate) fn synthetic_verify(
        self,
        scope: &SourceScope,
        expected_pin: Option<&str>,
        now_ms: u64,
        max_source_bytes: u64,
        gate: &mut WorkGate,
    ) -> Result<VerifiedWindow> {
        let (plan, records, frozen) = self.derive(scope, now_ms)?;
        ensure!(
            expected_pin.is_none_or(|d| d == frozen.source_pin_sha256_hex),
            "independent frozen source pin digest mismatch"
        );
        let snapshot = Snapshot {
            root: File::open(&self.locator.root)?,
            synthetic: true,
        };
        self.verify_bytes(
            &plan,
            records,
            frozen,
            snapshot,
            now_ms,
            max_source_bytes,
            gate,
        )
    }
}

fn manifest_records(plan: &RawWindowPlan) -> Result<Vec<LogicalMemberRecord>> {
    let descriptors: BTreeMap<_, _> = plan
        .members
        .iter()
        .map(|m| (&m.descriptor.logical_member_id, &m.descriptor))
        .collect();
    let layout: BTreeMap<_, _> = plan
        .layout
        .records
        .iter()
        .map(|r| (&r.logical_member_id, r))
        .collect();
    let mut records = Vec::with_capacity(plan.members.len());
    for segment in &plan.segments.segments {
        for id in &segment.ordered_member_ids {
            let m = descriptors
                .get(id)
                .context("missing frozen source descriptor")?;
            let r = layout.get(id).context("missing frozen layout record")?;
            records.push(LogicalMemberRecord {
                schema: LOGICAL_MEMBER_SCHEMA.into(),
                provider_id: m.provider_id.clone(),
                logical_member_id: id.clone(),
                logical_path: m.logical_path.clone(),
                source_dataset_id: m.source_dataset_id.clone(),
                physical_format: m.physical_format.clone(),
                provider_schema_id: m.provider_schema_id.clone(),
                event_start_utc_ns: m.event_start_utc_ns,
                event_end_utc_ns: m.event_end_utc_ns,
                bytes: m.bytes,
                sha256: m.sha256.clone(),
                source_identity: m.source_identity.clone(),
                layout_spec_digest: plan.layout.layout_spec_digest.clone(),
                layout_revision: r.layout_revision.clone(),
                index_partition_tuple: r.index_partition_tuple.clone(),
                usage_batch_tuple: r.usage_batch_tuple.clone(),
                pack_affinity_tuple: r.pack_affinity_tuple.clone(),
                batch_sort_tuple: r.batch_sort_tuple.clone(),
                access_keys: r.access_keys.clone(),
                batch_segment_digest: segment.segment_digest.clone(),
                standalone_hint: r.standalone_hint,
            });
        }
    }
    ensure!(
        records.len() == plan.members.len(),
        "frozen layout omitted source members"
    );
    Ok(records)
}

/// In-memory capability to read only the exact rehashed members of a held
/// snapshot. A deserialized JSON document is NOT a verified capability.
pub(crate) struct VerifiedWindow {
    pin: SourcePin,
    frozen: FrozenWindow,
    records: Vec<LogicalMemberRecord>,
    paths: BTreeMap<String, PathBuf>,
    snapshot: Snapshot,
    observed_at_ms: u64,
    observed_at: Instant,
    custody_path: Option<PathBuf>,
}

impl VerifiedWindow {
    pub(crate) fn scope(&self) -> &SourceScope {
        &self.pin.scope
    }
    pub(crate) fn frozen(&self) -> &FrozenWindow {
        &self.frozen
    }
    pub(crate) fn packing_policy_sha256(&self) -> &str {
        &self.pin.packing_policy_sha256
    }
    pub(crate) fn records(&self) -> &[LogicalMemberRecord] {
        &self.records
    }

    pub(crate) fn manifest_bytes(&self) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        for record in &self.records {
            write_line(&mut bytes, record)?;
        }
        ensure!(
            sha256_bytes(&bytes) == self.frozen.source_manifest_sha256_hex,
            "frozen source manifest drift"
        );
        Ok(bytes)
    }

    pub(crate) fn open_member(&self, record: &LogicalMemberRecord) -> Result<File> {
        ensure!(
            self.records.contains(record),
            "record is outside the verified source window"
        );
        self.snapshot.open_member(
            self.paths
                .get(&record.logical_member_id)
                .context("missing pinned source locator")?,
        )
    }

    pub(crate) fn recheck(&self, gate: &mut WorkGate) -> Result<()> {
        gate.require_shadow()?;
        gate.checkpoint()?;
        ensure!(
            self.observed_at_ms
                .checked_add(u64::try_from(self.observed_at.elapsed().as_millis())?)
                .is_some_and(|now| now < self.frozen.retained_until_ms),
            "source pin expired during assigned work"
        );
        self.snapshot.recheck(&self.pin.locator)?;
        gate.require_live()
    }

    /// Publish metadata no-clobber in independent owner-private custody;
    /// replay only identical bytes. Never write under a staging or V1
    /// source tree. There is deliberately no source/hold removal API.
    pub(crate) fn persist(&mut self, path: &Path, gate: &mut WorkGate) -> Result<()> {
        self.recheck(gate)?;
        let parent = path
            .parent()
            .context("source pin needs a custody directory")?;
        owner_private_directory(parent)?;
        ensure!(
            !parent.canonicalize()?.starts_with(&self.pin.locator.root),
            "pin output must be independent of the source snapshot"
        );
        let bytes = canonical_json_bytes(&self.pin)?;
        ensure!(
            bytes.len() as u64 <= MAX_PIN_BYTES,
            "source pin exceeds metadata ceiling"
        );
        let mut pending = tempfile::NamedTempFile::new_in(parent)?;
        for chunk in bytes.chunks(256 * 1024) {
            gate.require_live()?;
            pending.write_all(chunk)?;
        }
        pending.as_file().sync_all()?;
        match pending.persist_noclobber(path) {
            Ok(_) => File::open(parent)?.sync_all()?,
            Err(e) if e.error.kind() == io::ErrorKind::AlreadyExists => {
                ensure!(
                    read_pin(path, gate)? == self.pin,
                    "changed source pin replay"
                );
            }
            Err(e) => return Err(e.into()),
        }
        self.custody_path = Some(path.canonicalize()?);
        self.recheck(gate)
    }

    /// Ensure new spool work cannot consume or overwrite independent
    /// source custody. Verify the retained pin still has exact bytes.
    pub(crate) fn require_durable(&self, spool: &Path, gate: &mut WorkGate) -> Result<()> {
        self.recheck(gate)?;
        let pin_path = self
            .custody_path
            .as_ref()
            .context("source pin was not durably retained")?;
        let parent = spool
            .parent()
            .context("spool needs a parent")?
            .canonicalize()?;
        let custody = pin_path.parent().context("pin needs a custody parent")?;
        ensure!(
            !parent.starts_with(&self.pin.locator.root)
            && !parent.starts_with(custody)
            && !custody.starts_with(&parent) // use disjoint custody and staging roots
            && read_pin(pin_path, gate)? == self.pin,
            "source custody is missing, changed, or overlaps the staging spool"
        );
        self.recheck(gate)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use hyperliquid_provider::realtime_backup_layout::{
        LAYOUT_REF, MaterializationIdentity, SegmentReceipt, UploadSet,
    };
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;

    pub(crate) const NOW: u64 = 1_800_000_000_000;

    pub(crate) fn fixture_scope() -> SourceScope {
        let identity = |id: &str| ShadowArchiveIdentity {
            dataset_id: id.into(),
            archive_id: id.into(),
            physical_root_slug: id.into(),
        };
        SourceScope {
            enrollment_id: "enrolled-raw".into(),
            identity: identity("shadow-hl-raw"),
            source: ShadowSourceIdentity {
                identity: identity("hl-realtime"),
                stream_id: "raw-feed".into(),
                replayability: Replayability::UnreplayableRealtime,
            },
            layout_spec_ref: LAYOUT_REF.into(),
        }
    }

    pub(crate) fn fixture_pin(
        root: &Path,
        packing_sha: &str,
        lengths: &[u64],
    ) -> Result<SourcePin> {
        fixture_pin_with_incompressible(root, packing_sha, lengths, None)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "construct exact V1 receipt and materialization wire fixtures"
    )]
    pub(crate) fn fixture_pin_with_incompressible(
        root: &Path,
        packing_sha: &str,
        lengths: &[u64],
        incompressible: Option<usize>,
    ) -> Result<SourcePin> {
        let scope = fixture_scope();
        let snapshot = root.join("snapshot");
        fs::create_dir_all(&snapshot)?;
        let mut receipts = Vec::new();
        let mut files = Vec::new();
        for (i, length) in lengths.iter().enumerate() {
            let opened = 100 + 10 * u64::try_from(i)?;
            let segment = format!("shard-0-{opened}.sealed");
            let path = snapshot.join(&segment);
            let mut file = File::create_new(&path)?;
            if incompressible == Some(i) {
                // Fixed xorshift stream; exercise compression rejection,
                // not the already-compressed magic-byte shortcut.
                let mut random_state = 0x1234_5678_9abc_def0_u64;
                let mut left = *length;
                let mut buffer = [0_u8; 8192];
                while left > 0 {
                    for chunk in buffer.chunks_exact_mut(8) {
                        random_state ^= random_state << 13;
                        random_state ^= random_state >> 7;
                        random_state ^= random_state << 17;
                        chunk.copy_from_slice(&random_state.to_le_bytes());
                    }
                    let count = usize::try_from(left.min(buffer.len() as u64))?;
                    file.write_all(&buffer[..count])?;
                    left -= count as u64;
                }
            } else {
                let byte = u8::try_from(i + 65)?;
                io::copy(&mut io::repeat(byte).take(*length), &mut file)?;
            }
            file.sync_all()?;
            let hash = crate::v2_generation::file_sha256(&path)?;
            let prefix = "hyperliquid/realtime/v1/recorder/generation-1/shard-0";
            receipts.push(SegmentReceipt {
                schema: "carrack-segment-upload-receipt/v1".into(),
                segment: segment.clone(),
                encoding: "zstd".into(),
                uncompressed_sha256: hash.clone(),
                uncompressed_bytes: *length,
                compressed_sha256: sha256_bytes(b"synthetic compressed"),
                compressed_bytes: 10,
                records: 1,
                opened_at_ns: opened,
                sealed_at_ns: opened + 4,
                bucket: "raw-bucket".into(),
                object_key: format!("{prefix}/segments/{hash}.carrack-segment.zst"),
                receipt_key: format!("{prefix}/receipts/{segment}.upload.json"),
                destination_etag: Some("a".repeat(32)),
                completed_at: "2026-01-01T00:00:00Z".into(),
            });
            files.push((path, segment));
        }
        // The provider projection must reproduce the existing transfer
        // wire, field ordering and bytes, not a new receipt format.
        let upload_set = UploadSet {
            schema: "carrack-segment-upload-set/v1".into(),
            receipts,
        };
        let bytes = serde_json::to_vec(&upload_set)?;
        let v1: carrack_transfer::segment_upload::UploadSetManifest =
            serde_json::from_slice(&bytes)?;
        assert_eq!(serde_json::to_vec(&v1)?, bytes);
        let hash = sha256_bytes(&bytes);
        let task = sha256_bytes(
            format!("segment-stream-task:v1\0{}\0{hash}", scope.source.stream_id).as_bytes(),
        );
        let task_id = format!("task_{}", &task[..40]);
        let materialization = MaterializationIdentity {
            attempt: 1,
            hawk_executor_generation: 7,
            hawk_executor_id: "hawk".into(),
            materialization_kind: "segment_upload_set".into(),
            materialized_bytes: lengths.iter().sum(),
            receipt_schema: "carrack-segment-materialization/v1".into(),
            segment_count: lengths.len() as u64,
            task_id: task_id.clone(),
            upload_set_bucket: "raw-bucket".into(),
            upload_set_bytes: bytes.len() as u64,
            upload_set_object_key: format!("batch/{hash}.upload-set.json"),
            upload_set_sha256_hex: hash,
        };
        // M1 materialization receipt digest uses a sorted JSON object.
        let mat_digest = canonical_sha256(&serde_json::to_value(&materialization)?)?;
        assert_eq!(mat_digest, canonical_sha256(&materialization)?);
        let selected = upload_set
            .receipts
            .iter()
            .enumerate()
            .map(|(i, r)| -> Result<PendingMember> {
                Ok(PendingMember {
                    intake_seq: (i as u64 + 1) * 5,
                    expected_claim_revision: 0,
                    accepted_pair: AcceptedPair {
                        stream_id: scope.source.stream_id.clone(),
                        receipt_key: r.receipt_key.clone(),
                        receipt_sha256_hex: canonical_sha256(r)?,
                        batch_task_id: task_id.clone(),
                        materialization_attempt: 1,
                        materialization_receipt_sha256_hex: mat_digest.clone(),
                    },
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let target = snapshot.join("tasks").join(task_id).join("attempt-1");
        fs::create_dir_all(&target)?;
        for (path, segment) in files {
            fs::rename(path, target.join(segment))?;
        }
        let locator = SnapshotLocator {
            zfs_snapshot: "nvme0/carrack@shadow-fixture".into(),
            zfs_snapshot_guid: "12345".into(),
            hold_tag: scope.hold_tag(),
            root: snapshot,
            task_root: "tasks".into(),
        };
        Ok(SourcePin::new(
            scope,
            locator,
            packing_sha.into(),
            crate::v2_generation::shadow_encoder_revision(),
            ARCHIVE_LIFETIME_MS,
            selected,
            vec![AcceptedBatch {
                materialization,
                upload_set,
            }],
        ))
    }

    pub(crate) fn custody_dir(root: &Path) -> Result<PathBuf> {
        let path = root.join("custody");
        fs::create_dir_all(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
        Ok(path)
    }

    #[test]
    fn exact_control_window_pin_wire_golden_and_claim_replay() -> Result<()> {
        let mut window = FrozenWindow {
            source_manifest_sha256_hex: "a".repeat(64),
            source_pin_sha256_hex: String::new(),
            layout_spec_ref: "layout".into(),
            encoder_revision: "zstd/1.5.7/level-3/window-log-23/member-codes-v1".into(),
            retained_until_ms: 1000,
            members: vec![WindowMember {
                intake_seq: 1,
                expected_claim_revision: 0,
                accepted_pair: AcceptedPair {
                    stream_id: "stream".into(),
                    receipt_key: "receipt".into(),
                    receipt_sha256_hex: "b".repeat(64),
                    batch_task_id: "task".into(),
                    materialization_attempt: 1,
                    materialization_receipt_sha256_hex: "c".repeat(64),
                },
                source_pin_sha256_hex: "d".repeat(64),
            }],
        };
        // Independent compact typed JSON SHA-256 of the M1 fixture.
        let golden = "021191ff8941a778d999fc21f56619412b6ee8a4b3c518359532d06a88589745";
        assert_eq!(window.pin_digest()?, golden);
        window.source_pin_sha256_hex = golden.into();
        let mut selected = PendingMember {
            intake_seq: 1,
            expected_claim_revision: 8,
            accepted_pair: window.members[0].accepted_pair.clone(),
        };
        assert_eq!(
            window
                .with_current_claims(&[selected.clone()])?
                .pin_digest()?,
            golden
        );
        selected.accepted_pair.materialization_attempt += 1;
        assert!(window.with_current_claims(&[selected]).is_err());
        assert!(window.with_current_claims(&[]).is_err());
        Ok(())
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercise each immutable custody and replay binding on the same exact fixture"
    )]
    fn mutable_missing_expired_drifted_and_ambiguous_pins_hold() -> Result<()> {
        let root = tempfile::tempdir()?;
        let pin = fixture_pin(root.path(), &"a".repeat(64), &[4096, 8192])?;
        let scope = pin.scope.clone();
        let mut gate = WorkGate::local_shadow_test();
        let (_plan, _, frozen) = pin.derive(&scope, NOW)?;
        let held = format!(
            "{}\t{}\tfixture",
            pin.locator.zfs_snapshot, pin.locator.hold_tag
        );
        let mount = [pin.locator.zfs_snapshot.as_str(), "zfs"];
        assert!(verify_snapshot_metadata(&pin.locator, &mount, "12345\n", &held).is_ok());
        assert!(verify_snapshot_metadata(&pin.locator, &mount, "12346\n", &held).is_err());
        assert!(verify_snapshot_metadata(&pin.locator, &mount, "12345\n", "").is_err());
        assert!(
            verify_snapshot_metadata(&pin.locator, &["nvme0/carrack", "zfs"], "12345\n", &held)
                .is_err()
        );

        // The actual production path rejects even byte-identical files in
        // a mutable tree. Synthetic custody exists only within tests.
        assert!(
            pin.clone()
                .pin_assigned(&scope, NOW, MIB, &mut gate)
                .is_err()
        );
        let mut expired = pin.clone();
        expired.scope.source.replayability = Replayability::ReplayableUpstream;
        expired.retained_until_ms = NOW;
        assert!(expired.derive(&expired.scope, NOW).is_err());
        let mut short = pin.clone();
        short.retained_until_ms = NOW + 1;
        assert!(short.derive(&scope, NOW).is_err());
        let mut wrong_scope = scope.clone();
        wrong_scope.source.stream_id = "other-stream".into();
        assert!(pin.derive(&wrong_scope, NOW).is_err());
        let mut ambiguous = pin.clone();
        ambiguous.selected.push(ambiguous.selected[0].clone());
        assert!(ambiguous.derive(&scope, NOW).is_err());
        let mut changed = pin.clone();
        changed.encoder_revision = "zstd/other/level-3".into();
        assert!(changed.derive(&scope, NOW).is_err());
        let mut moved = pin.clone();
        moved.locator.zfs_snapshot_guid = "54321".into();
        assert!(
            moved
                .synthetic_verify(
                    &scope,
                    Some(&frozen.source_pin_sha256_hex),
                    NOW,
                    MIB,
                    &mut gate
                )
                .is_err()
        );
        assert!(
            pin.clone()
                .synthetic_verify(
                    &scope,
                    Some(&frozen.source_pin_sha256_hex),
                    NOW,
                    1,
                    &mut gate
                )
                .is_err()
        );

        let mut verified = pin.clone().synthetic_verify(
            &scope,
            Some(&frozen.source_pin_sha256_hex),
            NOW,
            MIB,
            &mut gate,
        )?;
        let custody = custody_dir(root.path())?.join("pin.json");
        verified.persist(&custody, &mut gate)?;
        verified.persist(&custody, &mut gate)?;
        let spool = root.path().join("spool");
        fs::create_dir(&spool)?;
        verified.require_durable(&spool.join("output"), &mut gate)?;
        let path = pin.locator.root.join(pin.locator.member_path(
            &pin.selected[0].accepted_pair,
            &pin.batches[0].upload_set.receipts[0].segment,
        )?);
        fs::write(&path, vec![0_u8; 4096])?;
        assert!(
            pin.clone()
                .synthetic_verify(
                    &scope,
                    Some(&frozen.source_pin_sha256_hex),
                    NOW,
                    MIB,
                    &mut gate
                )
                .is_err()
        );
        fs::remove_file(&path)?;
        assert!(
            pin.synthetic_verify(
                &scope,
                Some(&frozen.source_pin_sha256_hex),
                NOW,
                MIB,
                &mut gate
            )
            .is_err()
        );
        fs::write(&custody, b"changed")?;
        assert!(
            verified
                .require_durable(&spool.join("output"), &mut gate)
                .is_err()
        );
        Ok(())
    }
}
