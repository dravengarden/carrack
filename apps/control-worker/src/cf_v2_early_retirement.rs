//! Wave 2 temporary-copy retirement. The Worker switch is only an upper
//! bound. D1 separately checks enrollment, acceptance and exact evidence.

/// No explicit deployment setting means no early retirement.
pub(crate) const fn early_retirement_enabled() -> bool {
    false
}

fn level(repair: bool, setting: Option<&str>) -> u64 {
    let early = setting.map_or_else(early_retirement_enabled, |v| v == "true");
    match (repair, early) {
        (false, _) => 0,
        (true, false) => 1,
        (true, true) => 2,
    }
}

pub(crate) fn worker_level(env: &worker::Env) -> u64 {
    let setting = env.var("CARRACK_V2_SHADOW_EARLY_RETIREMENT_ENABLED").ok();
    level(
        crate::cf_v2_phase1_common::shadow::repair_enabled(env),
        setting.as_ref().map(ToString::to_string).as_deref(),
    )
}

/// Synthetic Wave 2 capability. Neither a policy flag nor a repair intent on
/// its own can enable a destructive class.
#[allow(
    dead_code,
    reason = "P2-09 consumes the synthetic predicate before integration"
)]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct RepairCapability {
    pub(crate) wave: u64,
    pub(crate) repair_enabled: bool,
    pub(crate) switch_enabled: bool,
}

#[allow(
    dead_code,
    reason = "P2-09 consumes the synthetic predicate before integration"
)]
impl RepairCapability {
    pub(crate) const fn enabled(self) -> bool {
        self.wave == 2 && self.repair_enabled && self.switch_enabled
    }
}

/// Inputs are projections of exact D1 authority, not caller assertions.
/// Common physical/hold/lease/absence checks are orthogonal to class
/// eligibility and would still be required in Wave 2.
#[allow(
    dead_code,
    reason = "P2-09 independently exercises superseded revision authority"
)]
#[derive(Clone, Copy, Debug, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent fail-closed eligibility observations"
)]
pub(crate) struct SupersededRevision {
    pub(crate) capability: RepairCapability,
    pub(crate) live_reservation: bool,
    pub(crate) same_ordinal_and_plan: bool,
    pub(crate) old_revision: u64,
    pub(crate) current_revision: u64,
    pub(crate) expected_replacement_revision: u64,
    pub(crate) replacement_pending: bool,
    pub(crate) old_revision_fenced_and_reconciled: bool,
    pub(crate) exact_reconstruction_pin: bool,
    pub(crate) source_retained_until_ms: u64,
    pub(crate) live_references: u64,
    pub(crate) retained_ciphertext_reuse: bool,
    pub(crate) committed_proof_reference: bool,
}

#[allow(
    dead_code,
    reason = "Wave 2 repair hook; not reachable from Wave 1 execution"
)]
pub(crate) fn superseded_revision(e: SupersededRevision, now: u64) -> bool {
    e.capability.enabled()
        && e.live_reservation
        && e.same_ordinal_and_plan
        && e.old_revision > 0
        && e.current_revision > e.old_revision
        && e.current_revision == e.expected_replacement_revision
        && e.replacement_pending
        && e.old_revision_fenced_and_reconciled
        && e.exact_reconstruction_pin
        && e.source_retained_until_ms > now
        && e.live_references == 0
        && !e.retained_ciphertext_reuse
        && !e.committed_proof_reference
}

#[allow(
    dead_code,
    reason = "P2-09 independently exercises incident-superseded authority"
)]
#[derive(Clone, Copy, Debug, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent fail-closed eligibility observations"
)]
pub(crate) struct IncidentSuperseded {
    pub(crate) capability: RepairCapability,
    pub(crate) committed_affected_proof: bool,
    pub(crate) exact_confirmed_loss: bool,
    pub(crate) incident_closed_by_exact_successor: bool,
    pub(crate) any_open_incident: bool,
    pub(crate) successor_committed: bool,
    pub(crate) successor_anchored: bool,
    pub(crate) successor_both_modes_distinct_domains: bool,
    pub(crate) successor_qualification_expires_at_ms: u64,
    pub(crate) live_references: u64,
    pub(crate) retained_ciphertext_reuse: bool,
}

#[allow(
    dead_code,
    reason = "Wave 2 repair hook; not reachable from Wave 1 execution"
)]
pub(crate) fn incident_superseded(e: IncidentSuperseded, now: u64) -> bool {
    e.capability.enabled()
        && e.committed_affected_proof
        && e.exact_confirmed_loss
        && e.incident_closed_by_exact_successor
        && !e.any_open_incident
        && e.successor_committed
        && e.successor_anchored
        && e.successor_both_modes_distinct_domains
        && e.successor_qualification_expires_at_ms > now
        && e.live_references == 0
        && !e.retained_ciphertext_reuse
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn early_requires_both_explicit_switches() {
        for setting in [None, Some("false"), Some("TRUE"), Some("1")] {
            assert_eq!(level(true, setting), 1);
        }
        assert_eq!(level(false, Some("true")), 0);
        assert_eq!(level(true, Some("true")), 2);
    }

    const WAVE2: RepairCapability = RepairCapability {
        wave: 2,
        repair_enabled: true,
        switch_enabled: true,
    };

    #[test]
    fn superseded_revision_requires_exact_fenced_reconstruction() {
        let mut e = SupersededRevision {
            capability: WAVE2,
            live_reservation: true,
            same_ordinal_and_plan: true,
            old_revision: 1,
            current_revision: 2,
            expected_replacement_revision: 2,
            replacement_pending: true,
            old_revision_fenced_and_reconciled: true,
            exact_reconstruction_pin: true,
            source_retained_until_ms: 100,
            ..Default::default()
        };
        assert!(superseded_revision(e, 99));
        assert!(!superseded_revision(e, 100));
        for changed in [
            SupersededRevision {
                capability: RepairCapability::default(),
                ..e
            },
            SupersededRevision {
                current_revision: 3,
                ..e
            },
            SupersededRevision {
                old_revision: 2,
                ..e
            },
            SupersededRevision {
                same_ordinal_and_plan: false,
                ..e
            },
            SupersededRevision {
                replacement_pending: false,
                ..e
            },
            SupersededRevision {
                old_revision_fenced_and_reconciled: false,
                ..e
            },
            SupersededRevision {
                exact_reconstruction_pin: false,
                ..e
            },
            SupersededRevision {
                live_reservation: false,
                ..e
            },
            SupersededRevision {
                retained_ciphertext_reuse: true,
                ..e
            },
            SupersededRevision {
                committed_proof_reference: true,
                ..e
            },
        ] {
            assert!(!superseded_revision(changed, 99));
        }
        e.live_references = 1;
        assert!(!superseded_revision(e, 99));
    }

    #[test]
    fn incident_superseded_never_uses_open_loss_or_wave_one() {
        let e = IncidentSuperseded {
            capability: WAVE2,
            committed_affected_proof: true,
            exact_confirmed_loss: true,
            incident_closed_by_exact_successor: true,
            successor_committed: true,
            successor_anchored: true,
            successor_both_modes_distinct_domains: true,
            successor_qualification_expires_at_ms: 100,
            ..Default::default()
        };
        assert!(incident_superseded(e, 99));
        assert!(!incident_superseded(e, 100));
        for changed in [
            IncidentSuperseded {
                capability: RepairCapability { wave: 1, ..WAVE2 },
                ..e
            },
            IncidentSuperseded {
                capability: RepairCapability {
                    switch_enabled: false,
                    ..WAVE2
                },
                ..e
            },
            IncidentSuperseded {
                any_open_incident: true,
                ..e
            },
            IncidentSuperseded {
                incident_closed_by_exact_successor: false,
                ..e
            },
            IncidentSuperseded {
                successor_committed: false,
                ..e
            },
            IncidentSuperseded {
                successor_anchored: false,
                ..e
            },
            IncidentSuperseded {
                successor_both_modes_distinct_domains: false,
                ..e
            },
            IncidentSuperseded {
                exact_confirmed_loss: false,
                ..e
            },
            IncidentSuperseded {
                committed_affected_proof: false,
                ..e
            },
            IncidentSuperseded {
                live_references: 1,
                ..e
            },
            IncidentSuperseded {
                retained_ciphertext_reuse: true,
                ..e
            },
        ] {
            assert!(!incident_superseded(changed, 99));
        }
        assert!(!early_retirement_enabled());
    }
}
