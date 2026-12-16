//! Deterministic schedule-cursor progression.

use serde::Deserialize;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::ProgramKind;

/// Exact persisted cursor state consumed by one scheduler CAS.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
pub struct ScheduleCursor {
    /// Immutable preset identity.
    pub preset_id: String,
    /// Immutable preset revision.
    pub preset_revision: u64,
    /// Schedule identity within the revision.
    pub schedule_id: String,
    /// Typed compiler identity.
    pub program_kind: ProgramKind,
    /// Fixed cadence.
    pub interval_seconds: u32,
    /// Next unmaterialized due slot.
    pub next_due_at_ms: u64,
    /// CAS revision.
    pub revision: u64,
}

/// Pure result persisted atomically with the planned run.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CursorAdvance {
    /// Stable content-derived automation run identity.
    pub run_id: String,
    /// Exact slot represented by the run.
    pub due_at_ms: u64,
    /// Next slot, advanced by exactly one interval.
    pub next_due_at_ms: u64,
    /// Winning cursor revision.
    pub next_revision: u64,
}

/// Cursor arithmetic failure that must block scheduling.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum CursorError {
    /// Advancing the due timestamp would overflow its persisted integer.
    #[error("next due timestamp overflow")]
    DueTimestampOverflow,
    /// Advancing the CAS revision would overflow its persisted integer.
    #[error("cursor revision overflow")]
    RevisionOverflow,
}

impl ScheduleCursor {
    /// Derive one run and one exact interval advancement.
    ///
    /// # Errors
    ///
    /// Returns an error instead of saturating if timestamp or revision
    /// arithmetic cannot be represented exactly.
    pub fn advance(&self) -> Result<CursorAdvance, CursorError> {
        let interval_ms = u64::from(self.interval_seconds) * 1_000;
        Ok(CursorAdvance {
            run_id: scheduled_run_id(
                &self.preset_id,
                self.preset_revision,
                &self.schedule_id,
                self.next_due_at_ms,
            ),
            due_at_ms: self.next_due_at_ms,
            next_due_at_ms: self
                .next_due_at_ms
                .checked_add(interval_ms)
                .ok_or(CursorError::DueTimestampOverflow)?,
            next_revision: self
                .revision
                .checked_add(1)
                .ok_or(CursorError::RevisionOverflow)?,
        })
    }
}

/// Stable run identifier shared by native tests and the Wasm runtime.
#[must_use]
pub fn scheduled_run_id(
    preset_id: &str,
    preset_revision: u64,
    schedule_id: &str,
    due_at_ms: u64,
) -> String {
    let canonical =
        format!("automation-run:v1:{preset_id}:{preset_revision}:{schedule_id}:{due_at_ms}");
    let digest = Sha256::digest(canonical.as_bytes());
    format!("run_{}", &hex::encode(digest)[..40])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cursor() -> ScheduleCursor {
        ScheduleCursor {
            preset_id: "production".into(),
            preset_revision: 2,
            schedule_id: "catalog-hydromancer".into(),
            program_kind: ProgramKind::CatalogScan,
            interval_seconds: 7_200,
            next_due_at_ms: 1_800_000,
            revision: 4,
        }
    }

    #[test]
    fn advances_one_interval_without_skipping_backlog() {
        let next = cursor().advance().unwrap();
        assert_eq!(next.due_at_ms, 1_800_000);
        assert_eq!(next.next_due_at_ms, 9_000_000);
        assert_eq!(next.next_revision, 5);
    }

    #[test]
    fn identity_pins_revision_schedule_and_due_slot() {
        let first = cursor().advance().unwrap().run_id;
        assert_eq!(first, "run_5957a99c7d26ae7406f05c0ed62cfcf234aa96be");
        assert_eq!(first, cursor().advance().unwrap().run_id);
        let mut later = cursor();
        later.next_due_at_ms += 1;
        assert_ne!(first, later.advance().unwrap().run_id);
        let mut revision = cursor();
        revision.preset_revision += 1;
        assert_ne!(first, revision.advance().unwrap().run_id);
    }

    #[test]
    fn arithmetic_overflow_fails_closed() {
        let mut due = cursor();
        due.next_due_at_ms = u64::MAX;
        assert_eq!(due.advance(), Err(CursorError::DueTimestampOverflow));

        let mut revision = cursor();
        revision.revision = u64::MAX;
        assert_eq!(revision.advance(), Err(CursorError::RevisionOverflow));
    }
}
