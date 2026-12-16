//! Read-side repair decisions. Only the owner operations can change D1.
//! A successful projection is valid at one ledger revision, never a grant.
#![allow(dead_code, reason = "P2-11 wires Wave 2 release integration")]

use crate::cf_v2_early_retirement::{self as retirement, IncidentSuperseded, RepairCapability};
use crate::cf_v2_phase1_retirement::shadow_batch::{FreezeGate, repair_only_allowed};
use crate::cf_v2_rollout_budget::shadow::{
    self as budget, CapacityLane, CapacitySnapshot, GenerationPlan, RepairGate, ReplacementCharge,
};
use crate::dataset_policy_support::{value_string, value_u64};
use worker::{Result, d1::D1Database};

fn gate(cap: RepairCapability) -> RepairGate {
    RepairGate {
        wave: cap.wave,
        capability_enabled: cap.repair_enabled,
        switch_enabled: cap.switch_enabled,
    }
}

// The terminal CAS already requires the full lease/grant/attempt drain.
// Verify its durable evidence and released claims at the *same* head.
const PREEMPTED: &str = "SELECT 1 AS ready FROM v2_shadow_generations g
 JOIN v2_shadow_heads h USING(archive_id)
 JOIN v2_shadow_abandonment_reconciliations d ON d.reservation_id=g.reservation_id
 JOIN v2_shadow_loss_incidents i ON i.incident_id=g.terminal_incident_id
 WHERE g.reservation_id=?1 AND g.terminal_incident_id=?2 AND g.generation_seq=?3
 AND g.kind='ordinary' AND g.state='abandoned' AND g.terminal_reason='repair_preemption'
 AND i.enrollment_id=g.enrollment_id AND i.kind='committed_loss'
 AND NOT EXISTS(SELECT 1 FROM v2_shadow_incident_resolutions r WHERE r.incident_id=i.incident_id)
 AND h.generation_seq+1=g.generation_seq AND h.reservation_id IS g.predecessor_reservation_id
 AND h.checkpoint_sha256=g.predecessor_checkpoint_sha256
 AND NOT EXISTS(SELECT 1 FROM v2_shadow_current_claims c WHERE c.reservation_id=g.reservation_id)
 AND NOT EXISTS(SELECT 1 FROM v2_shadow_generations x WHERE x.archive_id=g.archive_id AND x.state='reserved')";

pub(crate) async fn preemption_drained(
    db: &D1Database,
    reservation: &str,
    incident: &str,
    next: u64,
) -> Result<bool> {
    Ok(db
        .prepare(PREEMPTED)
        .bind(&[
            value_string(reservation),
            value_string(incident),
            value_u64(next)?,
        ])?
        .first::<u64>(Some("ready"))
        .await?
        == Some(1))
}

pub(crate) fn successor_revision(
    cap: RepairCapability,
    batch: FreezeGate,
    ledger: &CapacitySnapshot,
    original: &GenerationPlan,
    successor: &GenerationPlan,
) -> Result<Option<u64>> {
    // The batch projection is for repair only. Recheck it at this revision.
    // The exact successor projection checks C + (H-S), B + H and slot ownership.
    if !batch.open_confirmed_loss || !repair_only_allowed(batch, cap) {
        return Ok(None);
    }
    ledger
        .successor(successor, original.stored_bytes(), gate(cap))
        .map(Some)
}

pub(crate) enum Next {
    Reconcile,
    Reclaim,
    Allocate(ReplacementCharge),
    Abandon,
}

pub(crate) struct Reconstruction<'a> {
    pub(crate) reservation: &'a str,
    pub(crate) lane: CapacityLane,
    pub(crate) plan: &'a GenerationPlan,
    pub(crate) plaintext_bytes: u64,
    pub(crate) current_revision: u64,
    pub(crate) expected_revision: u64,
    pub(crate) retained_until_ms: u64,
    pub(crate) reconciled: bool,
    pub(crate) all_superseded_absent: bool,
}

impl Reconstruction<'_> {
    pub(crate) fn next(
        &self,
        cap: RepairCapability,
        ledger: &CapacitySnapshot,
        now: u64,
    ) -> Result<Next> {
        if !cap.enabled()
            || self.current_revision < 2
            || self.current_revision != self.expected_revision
            || !self.reconciled
            || self.retained_until_ms <= now
        {
            return Ok(Next::Reconcile);
        }
        if !self.all_superseded_absent {
            return Ok(Next::Reclaim);
        }
        Ok(
            match ledger.try_replacement(
                self.reservation,
                self.lane,
                self.plan.stored_bytes(),
                self.plan.max_ordinal_bytes(),
                self.plaintext_bytes,
                gate(cap),
            )? {
                Some(charge) => Next::Allocate(charge),
                None => Next::Abandon,
            },
        )
    }
}

pub(crate) async fn reuse_bytes(
    db: &D1Database,
    cap: RepairCapability,
    reservation: &str,
    ordinal: &str,
    revision: u64,
    winner: &str,
) -> Result<u64> {
    budget::sink_only_bytes(db, reservation, ordinal, revision, winner, gate(cap)).await
}

pub(crate) fn incident_retirable(
    e: IncidentSuperseded,
    qualified_at_ms: u64,
    resolved_at_ms: u64,
    now: u64,
) -> bool {
    retirement::incident_superseded(e, now)
        && qualified_at_ms > 0
        && resolved_at_ms >= qualified_at_ms
        && resolved_at_ms.checked_add(60_000).is_some_and(|t| t <= now)
}

#[cfg(test)]
mod tests {
    use super::*;
    const GIB: u64 = 1 << 30;
    const ON: RepairCapability = RepairCapability {
        wave: 2,
        repair_enabled: true,
        switch_enabled: true,
    };
    const PLAIN: u64 = GIB - 16448;

    fn ledger(charged: u64, ordinary: u64) -> CapacitySnapshot {
        serde_json::from_value(serde_json::json!({
            "revision":17,"charged_bytes":charged,"headroom_bytes":3*GIB,"successor_bytes":0,
            "slot_reservation_id":null,"slot_revision":1,"slot_ceiling_bytes":0,
            "ordinary_ceiling_bytes":3*GIB,"ordinary_lineage_bytes":ordinary,
            "successor_lineage_bytes":0,"unknown_legacy":0,"slot_drained":0
        }))
        .unwrap()
    }
    #[test]
    fn frozen_and_failed_batches_only_admit_the_exact_successor() {
        let plan = GenerationPlan::from_plaintext(&[PLAIN, 16448]).unwrap();
        let batch = FreezeGate {
            open_confirmed_loss: true,
            drill_frozen: true,
            drill_failed: true,
            exact_unchanged_head: true,
            verified_repair_source: true,
            eligible_successor_incident: true,
            no_other_holds: true,
            capacity_fits: true,
            ..FreezeGate::default()
        };
        let full = ledger(5 * GIB, 3 * GIB);
        assert!(full.ordinary(&plan).is_err());
        assert_eq!(
            successor_revision(ON, batch, &full, &plan, &plan).unwrap(),
            Some(17)
        );
        for held in [
            FreezeGate {
                capacity_fits: false,
                ..batch
            },
            FreezeGate {
                live_ordinary_reservation: true,
                ..batch
            },
            FreezeGate {
                exact_unchanged_head: false,
                ..batch
            },
            FreezeGate {
                verified_repair_source: false,
                ..batch
            },
            FreezeGate {
                open_confirmed_loss: false,
                ..batch
            },
        ] {
            assert_eq!(
                successor_revision(ON, held, &full, &plan, &plan).unwrap(),
                None
            );
        }
        let mut busy = full.clone();
        busy.slot_reservation_id = Some("other".into());
        for over in [
            ledger(5 * GIB + 1, 0),
            ledger(5 * GIB, 3 * GIB + 1),
            ledger(u64::MAX, 0),
            busy,
        ] {
            assert!(successor_revision(ON, batch, &over, &plan, &plan).is_err());
        }
    }

    #[test]
    fn exact_absence_precedes_allocation_or_terminal_failure() {
        let plan = GenerationPlan::from_plaintext(&[PLAIN, 16448]).unwrap();
        assert_eq!(plan.max_ordinal_bytes(), GIB);
        let mut r = Reconstruction {
            reservation: "next",
            lane: CapacityLane::Ordinary,
            plan: &plan,
            plaintext_bytes: PLAIN,
            current_revision: 2,
            expected_revision: 2,
            retained_until_ms: 50,
            reconciled: true,
            all_superseded_absent: false,
        };
        let full = ledger(5 * GIB, 3 * GIB);
        assert!(matches!(r.next(ON, &full, 1), Ok(Next::Reclaim)));
        r.all_superseded_absent = true;
        assert!(matches!(r.next(ON, &full, 1), Ok(Next::Abandon)));
        let mut freed = ledger(4 * GIB - PLAIN, 3 * GIB);
        assert!(matches!(r.next(ON, &freed, 1), Ok(Next::Allocate(_))));
        assert!(matches!(r.next(ON, &freed, 50), Ok(Next::Reconcile)));
        assert!(matches!(
            r.next(RepairCapability::default(), &full, 1),
            Ok(Next::Reconcile)
        ));
        freed.charged_bytes = u64::MAX;
        assert!(r.next(ON, &freed, 1).is_err());
        r.expected_revision = 1;
        assert!(matches!(r.next(ON, &full, 1), Ok(Next::Reconcile)));
    }
    #[test]
    fn resolved_successor_requires_delayed_fresh_independent_qualification() {
        let e = IncidentSuperseded {
            capability: ON,
            committed_affected_proof: true,
            exact_confirmed_loss: true,
            incident_closed_by_exact_successor: true,
            successor_committed: true,
            successor_anchored: true,
            successor_both_modes_distinct_domains: true,
            successor_qualification_expires_at_ms: 70000,
            ..IncidentSuperseded::default()
        };
        assert!(incident_retirable(e, 10, 20, 60020));
        for now in [60019, 70000] {
            assert!(!incident_retirable(e, 10, 20, now));
        }
        for held in [
            IncidentSuperseded {
                successor_anchored: false,
                ..e
            },
            IncidentSuperseded {
                successor_both_modes_distinct_domains: false,
                ..e
            },
            IncidentSuperseded {
                any_open_incident: true,
                ..e
            },
        ] {
            assert!(!incident_retirable(held, 10, 20, 60020));
        }
        assert!(!retirement::early_retirement_enabled());
    }
    #[test]
    fn terminal_evidence_is_required_on_migrated_schema() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        let mut files = std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/migrations"))
            .unwrap()
            .map(|f| f.unwrap().path())
            .filter(|p| p.extension().is_some_and(|ext| ext == "sql"))
            .collect::<Vec<_>>();
        files.sort();
        for file in files {
            db.execute_batch(&std::fs::read_to_string(file).unwrap())
                .unwrap();
        }
        assert!(
            !db.prepare(PREEMPTED)
                .unwrap()
                .exists(("r", "loss", 2))
                .unwrap()
        );
    }
}
