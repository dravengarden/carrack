//! Finite repair work selected by Control. No local successor selection,
//! key issuance, source substitution or capacity release.
#![allow(dead_code, reason = "P2-11 wires Wave 2 release integration")]

use crate::{
    v2_discover::SelectedChain,
    v2_generation::{
        DATA_BUNDLE, PreparedGeneration, file_sha256,
        shadow::{self, PackingPolicy, PlanAuthority},
    },
    v2_restore,
    v2_source_pin::{SourcePin, SourceScope, VerifiedWindow},
    v2_staging::shadow::{StageBinding, verify_stage_pack},
    v2_work_gate::WorkGate,
};
use anyhow::{Context, Result, ensure};
use carrack_backup_pack::{KeyringExportBundle, recovery_v2::ObjectPlanEntry};
use carrack_cf_data_plane::attempt_grant::shadow::Repair;
use std::path::Path;

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Roots<'a> {
    pub(crate) membership: &'a str,
    pub(crate) namespace: &'a str,
}
pub(crate) struct Original<'a> {
    pub(crate) authority: &'a PlanAuthority,
    pub(crate) generation: &'a PreparedGeneration,
    pub(crate) policy: &'a PackingPolicy,
    pub(crate) roots: Roots<'a>,
    pub(crate) retained_until_ms: u64,
}

impl Original<'_> {
    pub(crate) fn reopen(
        &self,
        path: &Path,
        scope: &SourceScope,
        now: u64,
        limit: u64,
        gate: &mut WorkGate,
    ) -> Result<VerifiedWindow> {
        ensure!(
            self.retained_until_ms > now,
            "hold repair: expired source pin, abandon reserved work"
        );
        let source = SourcePin::reopen(
            path,
            scope,
            &self.authority.source_pin_sha256_hex,
            now,
            limit,
            gate,
        )
        .context(
            "hold repair: retained source pin missing or changed, reconcile before abandonment",
        )?;
        self.verify(&source, now)?;
        Ok(source)
    }

    fn verify(&self, source: &VerifiedWindow, now: u64) -> Result<()> {
        let frozen = source.frozen();
        ensure!(
            frozen.retained_until_ms == self.retained_until_ms && self.retained_until_ms > now,
            "hold repair: expired or changed retention, abandon reserved work"
        );
        let signed = self
            .authority
            .verify(source, self.policy, self.generation)
            .context("hold repair: source or signed plan changed")?;
        ensure!(
            signed.checkpoint.logical_membership_root == self.roots.membership
                && signed.checkpoint.namespace_root == self.roots.namespace,
            "hold repair: frozen roots changed"
        );
        Ok(())
    }

    /// Recreate the signer's data input from pinned custody. A successor
    /// gets a fresh checkpoint and recovery packs, but its data bundle must
    /// match the original prepare result including the complete extent plan.
    pub(crate) fn successor_data(
        &self,
        source: &VerifiedWindow,
        now: u64,
        expected_bundle: &str,
        output: &Path,
        gate: &mut WorkGate,
    ) -> Result<()> {
        self.verify(source, now)?;
        let data = shadow::prepare_data(source, self.policy, output, gate)?;
        ensure!(
            data.source_manifest_sha256 == self.roots.membership
                && data.inventory_sha256 == self.roots.namespace
                && file_sha256(&output.join(DATA_BUNDLE))? == expected_bundle,
            "hold repair: original data bundle, extent geometry or namespace changed"
        );
        Ok(())
    }

    /// Rebuild the exact D/R plan and publish only the assigned ordinal.
    /// The runner must still validate the leased grant before upload.
    pub(crate) fn rebuild(
        &self,
        source: &VerifiedWindow,
        work: &StageWork<'_>,
        output: &Path,
        gate: &mut WorkGate,
    ) -> Result<ObjectPlanEntry> {
        self.verify(source, work.now_ms)?;
        let entry = self
            .generation
            .object_plan
            .iter()
            .find(|e| e.ordinal() == work.binding.ordinal)
            .context("ordinal outside frozen plan")?;
        work.binding
            .validate_repair(self.authority, entry, work.current_revision, work.repair)?;
        let Repair::Reconstruction {
            source_pin_sha256_hex,
            ..
        } = work.repair
        else {
            anyhow::bail!("only a reconstruction grant can re-stage an existing ordinal");
        };
        ensure!(
            source_pin_sha256_hex == &self.authority.source_pin_sha256_hex,
            "changed reconstruction pin"
        );
        let cipher = carrack_backup_pack::carrenc1_encoded_bytes(entry.plaintext_bytes())?;
        ensure!(
            cipher <= 1 << 30
                && entry.plaintext_bytes().checked_add(cipher) == Some(work.reserved_bytes),
            "missing exact stage and seal reservation"
        );
        let rebuilt = shadow::reconstruct_ordinal(
            source,
            self.policy,
            self.authority,
            self.generation,
            entry.ordinal(),
            output,
            gate,
        )?;
        verify_stage_pack(output, source, &rebuilt, gate)?;
        Ok(rebuilt)
    }
}

pub(crate) struct StageWork<'a> {
    pub(crate) binding: &'a StageBinding,
    pub(crate) repair: &'a Repair,
    pub(crate) current_revision: u64,
    pub(crate) reserved_bytes: u64,
    pub(crate) now_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Winner<'a> {
    pub(crate) reservation: &'a str,
    pub(crate) ordinal: &'a str,
    pub(crate) sealed_revision: u64,
    pub(crate) attempt: &'a str,
    pub(crate) bucket: &'a str,
    pub(crate) key: &'a str,
    pub(crate) incarnation: &'a str,
    pub(crate) etag: &'a str,
    pub(crate) bytes: u64,
    pub(crate) sha256: &'a str,
}

/// This branch produces no writable staging path.
pub(crate) fn sink_only(
    expected: &Winner<'_>,
    observed: &Winner<'_>,
    selected: u64,
    current: u64,
) -> Result<u64> {
    ensure!(
        selected == current && expected.sealed_revision > 0 && expected.sealed_revision < current,
        "stale retained ciphertext revision"
    );
    ensure!(
        expected == observed
            && (1..=1 << 30).contains(&expected.bytes)
            && [
                expected.reservation,
                expected.ordinal,
                expected.attempt,
                expected.bucket,
                expected.key,
                expected.incarnation,
                expected.etag
            ]
            .iter()
            .all(|v| !v.is_empty())
            && carrack_cf_data_plane::auth::valid_hex_sha256(expected.sha256),
        "retained winner differs from exact verified ciphertext"
    );
    Ok(0)
}

/// Require the authenticated active selection to contain the requested
/// supersession before publishing any files. Discovery verifies both custody
/// heads and every intervening signed link, including retained metadata.
pub(crate) fn restore_repaired(
    chain: &SelectedChain,
    keys: &KeyringExportBundle,
    objects: &Path,
    output: &Path,
    incident: &str,
    affected_proof: &str,
    roots: &Roots<'_>,
) -> Result<()> {
    let windows = chain.windows();
    let (index, window) = windows
        .iter()
        .enumerate()
        .find(|(_, w)| {
            w.retained().signed.marker.repair.as_ref().is_some_and(|r| {
                r.link.incident_id == incident && r.link.affected_proof_id == affected_proof
            })
        })
        .context("expected successor absent from active anchored chain")?;
    let auth = &window.retained().signed.marker.authority;
    ensure!(
        auth.source_manifest_sha256_hex == roots.membership
            && auth.namespace_root_sha256 == roots.namespace
            && chain
                .anchored()
                .metadata()
                .windows()
                .iter()
                .any(|w| w.retained() == window.retained()),
        "repaired window differs from original roots or dual custody"
    );
    let results = v2_restore::shadow::restore_chain(chain, keys, objects, output)?;
    ensure!(
        results
            .get(index)
            .is_some_and(|r| r.proof_id == auth.proof_id
                && r.logical_membership_root_sha256 == roots.membership),
        "restored payload differs from authenticated successor"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v2_source_pin::tests::{NOW, custody_dir, fixture_pin, fixture_scope};
    use carrack_backup_pack::{
        DestinationCapabilities, MAX_CLOUDFLARE_SEAL_PACK_BYTES, PhysicalPlanPolicy,
        V4_PACK_FORMAT_REVISION, recovery_v2::MAX_EXTENT_BYTES,
    };
    use serde_json::json;
    use std::fs;
    const MIB: u64 = 1 << 20;

    #[test]
    fn signed_replay_and_fork_cannot_replace_the_original_twice() {
        use carrack_backup_pack::recovery_v2::shadow::VerifiedMetadata;
        let f = crate::v2_discover::shadow_fixture::Fixture::new();
        for repairs in [[(0, "first"), (0, "fork")], [(0, "first"), (2, "first")]] {
            let (links, _) = f.repaired_history(&repairs);
            assert!(
                VerifiedMetadata::verify(links, &f.pins(), &f.signer.verifying_key_b64()).is_err()
            );
        }
    }

    #[test]
    fn retained_winner_is_read_only_and_exact() {
        let sha = "a".repeat(64);
        let w = Winner {
            reservation: "r",
            ordinal: "D0",
            sealed_revision: 1,
            attempt: "seal",
            bucket: "bucket",
            key: "key",
            incarnation: "i",
            etag: "etag",
            bytes: 1 << 30,
            sha256: &sha,
        };
        assert_eq!(sink_only(&w, &w, 2, 2).unwrap(), 0);
        assert!(sink_only(&w, &w, 2, 3).is_err());
        for wrong in [
            Winner {
                incarnation: "other",
                ..w.clone()
            },
            Winner {
                etag: "stale",
                ..w.clone()
            },
            Winner {
                bytes: 1,
                ..w.clone()
            },
            Winner {
                sha256: "bad",
                ..w.clone()
            },
            Winner {
                attempt: "old",
                ..w.clone()
            },
        ] {
            assert!(sink_only(&w, &wrong, 2, 2).is_err());
        }
    }

    #[test]
    fn absent_historical_payload_and_marker_restore_to_original_paths() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let mut f = v2_restore::shadow_tests::repaired_history(tmp.path())?;
        let metadata = f.f.verify_metadata(&f.history);
        let old = &f.history[0];
        f.markers.remove(&old.commitment.locator.provider_file_id);
        fs::remove_dir_all(v2_restore::shadow::window_directory(
            &f.objects,
            &metadata.windows()[0],
        ))?;
        let locators = metadata.windows()[1..]
            .iter()
            .flat_map(carrack_backup_pack::recovery_v2::shadow::VerifiedWindow::protected_locators)
            .collect::<Vec<_>>();
        let selected =
            crate::v2_discover::tests::discover_fixture(&f.f, &f.history, &f.markers, &locators)?;
        let a = &old.signed.marker.authority;
        let roots = Roots {
            membership: &a.source_manifest_sha256_hex,
            namespace: &a.namespace_root_sha256,
        };
        let out = tmp.path().join("restored");
        for (loss, proof) in [("other", &*a.proof_id), ("exact-incident-k", "fork")] {
            assert!(
                restore_repaired(&selected, &f.f.keys, &f.objects, &out, loss, proof, &roots)
                    .is_err()
            );
            assert!(!out.exists());
        }
        restore_repaired(
            &selected,
            &f.f.keys,
            &f.objects,
            &out,
            "exact-incident-k",
            &a.proof_id,
            &roots,
        )?;
        let raw=out.join("hyperliquid/raw/realtime/raw-feed/hyperliquid/realtime/v1/recorder/generation-1/shard-0");
        assert_eq!(fs::read(raw.join("shard-0-100.sealed"))?, vec![b'A'; 8192]);
        assert_eq!(fs::read(raw.join("shard-0-110.sealed"))?, vec![b'B'; 8192]);
        Ok(())
    }
    fn packing_policy(
        scope: &crate::v2_source_pin::SourceScope,
        policy_digest: &str,
    ) -> Result<shadow::PackingPolicy> {
        // Exercise the exact P2-04 typed policy and writer rather than a
        // handcrafted recovery pack that bypasses source custody/geometry.
        let mut physical = PhysicalPlanPolicy::range_aware_v4(DestinationCapabilities {
            generation: "synthetic-generation".into(),
            capability_digest: "a".repeat(64),
            maximum_object_bytes: 1024 * MIB,
            exact_range_reads: true,
            maximum_range_bytes: Some(1024 * MIB),
        });
        physical.planner_revision = "carrack-hawk-physical-planner/v1".into();
        physical.packer_revision = V4_PACK_FORMAT_REVISION.into();
        physical.target_pack_bytes = 960 * MIB;
        physical.maximum_pack_bytes = MAX_CLOUDFLARE_SEAL_PACK_BYTES;
        physical.maximum_pack_members = 4096;
        physical.standalone_threshold_bytes = MAX_EXTENT_BYTES + 1;
        physical.honor_standalone_hints = false;
        physical.allow_cross_usage_batch_packs = false;
        let p: shadow::PackingPolicy = serde_json::from_value(json!({
            "hawk":{"schema":"carrack-hawk-v2-packing-policy/v1","dataset_id":scope.identity.dataset_id,
                "dataset_policy_digest_hex":policy_digest,"pack_format":"carrpkv2_member_codecs_v4",
                "member_zstd_level":3,"extent_bytes":MAX_EXTENT_BYTES,"physical":physical},
            "max_objects":24,"max_stored_bytes":2048*MIB,"max_encoded_bytes":1024*MIB
        }))?;
        p.validate(scope)?;
        Ok(p)
    }

    #[test]
    fn rebuild_after_total_staging_loss() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let scope = fixture_scope();
        let policy = packing_policy(&scope, &"c".repeat(64))?;
        let pin = fixture_pin(tmp.path(), &policy.digest()?, &[8192])?;
        let mut gate = WorkGate::local_shadow_test();
        let mut source = pin.synthetic_verify(&scope, None, NOW, MIB, &mut gate)?;
        let path = custody_dir(tmp.path())?.join("pin.json");
        source.persist(&path, &mut gate)?;
        let spool = tmp.path().join("spool");
        fs::create_dir(&spool)?;
        let data = spool.join("data");
        let recovery = spool.join("recovery");
        let bundle = shadow::prepare_data(&source, &policy, &data, &mut gate)?;
        let (evidence, expected, signer) = crate::backup_keyring::shadow_tests::fixture(
            &scope.identity.archive_id,
            &scope.enrollment_id,
        )?;
        let binding = shadow::PreparationBinding {
            reservation: shadow::ReservationRef {
                enrollment_id: scope.enrollment_id.clone(),
                reservation_id: "precommit-repair".into(),
                generation_seq: 2,
            },
            predecessor: shadow::HeadRef {
                generation_seq: 1,
                reservation_id: Some("g1".into()),
                checkpoint_sha256: "a".repeat(64),
            },
            activation_seq: 1,
        };
        let expected_bundle = file_sha256(&data.join(DATA_BUNDLE))?;
        let prepared = shadow::sign_generation(
            &source,
            &policy,
            &binding,
            &evidence.verify(&expected, NOW)?,
            &signer,
            &data,
            &expected_bundle,
            &recovery,
            &mut gate,
        )?;
        let generation = &prepared.generation;
        let authority = PlanAuthority {
            reservation: binding.reservation,
            archive_id: scope.identity.archive_id.clone(),
            activation_seq: 1,
            policy_digest_hex: generation.dataset_policy_digest_hex.clone(),
            source_pin_sha256_hex: prepared.window.source_pin_sha256_hex.clone(),
            reserved_checkpoint_sha256: generation.checkpoint()?.reserved_checkpoint_sha256()?,
            frozen_plan_digest_hex: generation.frozen_plan_digest_hex.clone(),
            ed25519_verify_public_key_b64: signer.verifying_key_b64(),
        };
        fs::remove_dir_all(&data)?;
        fs::remove_dir_all(&recovery)?;
        let mut original = Original {
            authority: &authority,
            generation,
            policy: &policy,
            retained_until_ms: prepared.window.retained_until_ms,
            roots: Roots {
                membership: &prepared.window.source_manifest_sha256_hex,
                namespace: &bundle.inventory_sha256,
            },
        };
        assert!(
            original
                .reopen(&spool.join("absent"), &scope, NOW, MIB, &mut gate)
                .is_err()
        );
        assert!(
            original
                .verify(&source, original.retained_until_ms)
                .is_err()
        );
        original.roots.namespace = "changed";
        assert!(original.verify(&source, NOW).is_err());
        original.roots.namespace = &bundle.inventory_sha256;
        drop(source);
        let persisted: SourcePin = serde_json::from_slice(&fs::read(&path)?)?;
        let mut reopened = persisted.synthetic_verify(
            &scope,
            Some(&authority.source_pin_sha256_hex),
            NOW,
            MIB,
            &mut gate,
        )?;
        reopened.persist(&path, &mut gate)?;
        original.successor_data(&reopened, NOW, &expected_bundle, &data, &mut gate)?;
        fs::remove_dir_all(&data)?;
        exercise_rebuild(&original, &reopened, &spool, &mut gate)?;
        if let Some(dir) = std::env::var_os("CARRACK_LOCAL_REPAIR_FIXTURE") {
            let mut file = fs::File::create_new(Path::new(&dir).join("signed.json"))?;
            serde_json::to_writer(
                &mut file,
                &json!({"report":prepared,"checkpoint":authority.reserved_checkpoint_sha256}),
            )?;
        }
        Ok(())
    }

    fn exercise_rebuild(
        original: &Original<'_>,
        source: &VerifiedWindow,
        spool: &Path,
        gate: &mut WorkGate,
    ) -> Result<()> {
        let authority = original.authority;
        let generation = original.generation;
        for entry in &generation.object_plan {
            let binding = StageBinding {
                reservation: authority.reservation.clone(),
                archive_id: authority.archive_id.clone(),
                ordinal: entry.ordinal().into(),
                attempt_set_revision: 3,
                attempt_id: "assigned-stage".into(),
                plan_binding_digest_hex: entry.plan_binding_digest_hex()?,
            };
            let repair = Repair::Reconstruction {
                incident_id: "loss".into(),
                source_pin_id: "pin".into(),
                source_pin_sha256_hex: authority.source_pin_sha256_hex.clone(),
            };
            let mut work = StageWork {
                binding: &binding,
                repair: &repair,
                current_revision: 2,
                reserved_bytes: 0,
                now_ms: NOW,
            };
            let out = spool.join(entry.ordinal());
            assert!(original.rebuild(source, &work, &out, gate).is_err());
            work.current_revision = 3;
            assert!(original.rebuild(source, &work, &out, gate).is_err());
            assert!(!out.exists());
            work.reserved_bytes = entry.plaintext_bytes()
                + carrack_backup_pack::carrenc1_encoded_bytes(entry.plaintext_bytes())?;
            assert_eq!(&original.rebuild(source, &work, &out, gate)?, entry);
        }
        Ok(())
    }
}
