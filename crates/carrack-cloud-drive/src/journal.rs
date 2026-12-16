use crate::model::{canonical_bytes, canonical_digest};
use crate::{
    CloudDriveError, UPLOAD_PART_RECEIPT_SCHEMA, UploadPlan, UploadState, UploadStateRecord,
    UploadTransition, UploadedPartReceipt, apply_transition,
};
use rusqlite::{Connection, OptionalExtension as _, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::path::Path;
use std::time::Duration;

const JOURNAL_SCHEMA_VERSION: i64 = 1;
const JOURNAL_SCHEMA: &str = r"
CREATE TABLE IF NOT EXISTS upload_plans (
    attempt_id TEXT PRIMARY KEY,
    plan_sha256 TEXT NOT NULL UNIQUE CHECK (length(plan_sha256) = 64),
    body BLOB NOT NULL,
    created_at_unix_ms INTEGER NOT NULL CHECK (created_at_unix_ms > 0)
) STRICT, WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS upload_states (
    attempt_id TEXT NOT NULL REFERENCES upload_plans(attempt_id),
    revision INTEGER NOT NULL CHECK (revision >= 0),
    state TEXT NOT NULL,
    state_sha256 TEXT NOT NULL UNIQUE CHECK (length(state_sha256) = 64),
    previous_state_sha256 TEXT CHECK (
        previous_state_sha256 IS NULL OR length(previous_state_sha256) = 64
    ),
    body BLOB NOT NULL,
    updated_at_unix_ms INTEGER NOT NULL CHECK (updated_at_unix_ms > 0),
    PRIMARY KEY (attempt_id, revision)
) STRICT, WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS upload_states_latest
    ON upload_states(attempt_id, revision DESC);

CREATE TABLE IF NOT EXISTS upload_part_receipts (
    attempt_id TEXT NOT NULL REFERENCES upload_plans(attempt_id),
    part_number INTEGER NOT NULL CHECK (part_number > 0),
    committed_state_revision INTEGER NOT NULL CHECK (committed_state_revision > 0),
    receipt_sha256 TEXT NOT NULL UNIQUE CHECK (length(receipt_sha256) = 64),
    body BLOB NOT NULL,
    recorded_at_unix_ms INTEGER NOT NULL CHECK (recorded_at_unix_ms > 0),
    PRIMARY KEY (attempt_id, part_number)
) STRICT, WITHOUT ROWID;

PRAGMA user_version = 1;
";

/// Complete validated local recovery snapshot for one upload attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UploadSnapshot {
    /// Immutable upload plan.
    pub plan: UploadPlan,
    /// Latest append-only state revision.
    pub state: UploadStateRecord,
    /// Ordered durable multipart receipts.
    pub receipts: Vec<UploadedPartReceipt>,
}

/// Hawk-local append-only `SQLite` upload journal.
pub struct UploadJournal {
    connection: Connection,
}

impl UploadJournal {
    /// Opens or initializes a durable upload journal.
    ///
    /// The journal uses WAL plus `synchronous=FULL`; every external mutation
    /// must be preceded and followed by the corresponding API call here.
    ///
    /// # Errors
    ///
    /// Returns an error for unsupported schema versions or `SQLite` failures.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, CloudDriveError> {
        let connection = Connection::open(path)?;
        connection.busy_timeout(Duration::from_secs(5))?;
        connection.pragma_update(None, "foreign_keys", "ON")?;
        connection.pragma_update(None, "trusted_schema", "OFF")?;
        connection.pragma_update(None, "synchronous", "FULL")?;
        connection.pragma_update(None, "journal_mode", "WAL")?;
        let version: i64 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
        if !matches!(version, 0 | JOURNAL_SCHEMA_VERSION) {
            return Err(CloudDriveError::Journal(format!(
                "unsupported upload journal schema version {version}"
            )));
        }
        if version == 0 {
            connection.execute_batch(JOURNAL_SCHEMA)?;
        }
        Ok(Self { connection })
    }

    /// Creates one immutable plan and its initial state atomically.
    ///
    /// Repeating the exact same plan is idempotent. Reusing either its attempt
    /// identity or digest for different canonical bytes is rejected.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid plans, immutable collisions, corruption,
    /// or `SQLite` failures.
    pub fn create(
        &mut self,
        plan: &UploadPlan,
        now_unix_ms: i64,
    ) -> Result<UploadSnapshot, CloudDriveError> {
        plan.validate()?;
        if now_unix_ms <= 0 {
            return Err(CloudDriveError::Journal(
                "upload-plan timestamp must be positive".to_owned(),
            ));
        }
        let plan_digest = plan.digest()?;
        let plan_body = canonical_bytes(plan)?;
        let initial = UploadStateRecord::initial(plan, now_unix_ms)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;

        if let Some((stored_digest, stored_body)) = transaction
            .query_row(
                "SELECT plan_sha256, body FROM upload_plans WHERE attempt_id = ?1",
                [&plan.attempt_id],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?)),
            )
            .optional()?
        {
            if stored_digest != plan_digest || stored_body != plan_body {
                return Err(CloudDriveError::Conflict(
                    "upload attempt identity was reused for a different plan".to_owned(),
                ));
            }
            transaction.commit()?;
            return self.load_required(&plan.attempt_id);
        }

        if transaction
            .query_row(
                "SELECT attempt_id FROM upload_plans WHERE plan_sha256 = ?1",
                [&plan_digest],
                |row| row.get::<_, String>(0),
            )
            .optional()?
            .is_some()
        {
            return Err(CloudDriveError::Conflict(
                "upload-plan digest already belongs to another attempt".to_owned(),
            ));
        }
        transaction.execute(
            "INSERT INTO upload_plans
                (attempt_id, plan_sha256, body, created_at_unix_ms)
             VALUES (?1, ?2, ?3, ?4)",
            params![plan.attempt_id, plan_digest, plan_body, now_unix_ms],
        )?;
        insert_state(&transaction, &initial)?;
        transaction.commit()?;
        self.load_required(&plan.attempt_id)
    }

    /// Loads and validates one complete recovery snapshot.
    ///
    /// # Errors
    ///
    /// Returns an error when any canonical body, digest, revision, or hash-chain
    /// relationship is malformed.
    pub fn load(&self, attempt_id: &str) -> Result<Option<UploadSnapshot>, CloudDriveError> {
        let Some((stored_plan_digest, plan_body)) = self
            .connection
            .query_row(
                "SELECT plan_sha256, body FROM upload_plans WHERE attempt_id = ?1",
                [attempt_id],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?)),
            )
            .optional()?
        else {
            return Ok(None);
        };
        let plan: UploadPlan = decode_canonical("upload plan", &plan_body)?;
        plan.validate()?;
        if plan.attempt_id != attempt_id || plan.digest()? != stored_plan_digest {
            return Err(CloudDriveError::Corrupt(
                "stored upload plan identity or digest does not match".to_owned(),
            ));
        }

        let mut statement = self.connection.prepare(
            "SELECT revision, state, state_sha256, previous_state_sha256, body,
                    updated_at_unix_ms
             FROM upload_states WHERE attempt_id = ?1 ORDER BY revision",
        )?;
        let rows = statement.query_map([attempt_id], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Option<String>>(3)?,
                row.get::<_, Vec<u8>>(4)?,
                row.get::<_, i64>(5)?,
            ))
        })?;
        let mut history = Vec::new();
        let mut previous_digest: Option<String> = None;
        for (expected_revision, row) in rows.enumerate() {
            let (revision, state_name, stored_digest, stored_previous, body, updated_at) = row?;
            let expected_revision = i64::try_from(expected_revision).map_err(|error| {
                CloudDriveError::Corrupt(format!("upload-state revision conversion: {error}"))
            })?;
            let state: UploadStateRecord = decode_canonical("upload state", &body)?;
            state.validate(&plan)?;
            if revision != expected_revision
                || state.revision
                    != u64::try_from(revision).map_err(|error| {
                        CloudDriveError::Corrupt(format!("negative upload-state revision: {error}"))
                    })?
                || state_name != state_label(state.state)
                || state.updated_at_unix_ms != updated_at
                || state.previous_state_sha256 != stored_previous
                || stored_previous != previous_digest
                || state.digest()? != stored_digest
            {
                return Err(CloudDriveError::Corrupt(
                    "upload-state body, digest, or hash chain is inconsistent".to_owned(),
                ));
            }
            previous_digest = Some(stored_digest);
            history.push(state);
        }
        drop(statement);
        let state = history.last().cloned().ok_or_else(|| {
            CloudDriveError::Corrupt("upload plan has no initial state".to_owned())
        })?;

        let receipt_records = self.load_receipts(&plan)?;
        validate_history(&plan, &history, &receipt_records)?;
        let receipts = receipt_records
            .into_iter()
            .map(|record| record.receipt)
            .collect::<Vec<_>>();
        validate_receipt_relationships(&plan, &state, &receipts)?;
        Ok(Some(UploadSnapshot {
            plan,
            state,
            receipts,
        }))
    }

    /// Atomically appends one legal compare-and-swap state transition.
    ///
    /// # Errors
    ///
    /// Returns a conflict when `snapshot` is stale, or an invariant/SQLite
    /// error when the transition cannot be committed exactly once.
    pub fn transition(
        &mut self,
        snapshot: &UploadSnapshot,
        transition: UploadTransition,
        now_unix_ms: i64,
    ) -> Result<UploadSnapshot, CloudDriveError> {
        if matches!(transition, UploadTransition::PartRecorded(_)) {
            return Err(CloudDriveError::Conflict(
                "part completion must use record_part for atomic receipt storage".to_owned(),
            ));
        }
        self.require_snapshot(snapshot)?;
        let next = apply_transition(&snapshot.plan, &snapshot.state, transition, now_unix_ms)?;
        validate_receipt_relationships(&snapshot.plan, &next, &snapshot.receipts)?;
        let expected_digest = snapshot.state.digest()?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        require_current(&transaction, &snapshot.plan.attempt_id, &expected_digest)?;
        insert_state(&transaction, &next)?;
        transaction.commit()?;
        self.load_required(&snapshot.plan.attempt_id)
    }

    /// Atomically stores one immutable part receipt and clears its active
    /// pre-side-effect marker in the next hash-chained state revision.
    ///
    /// Repeating an already committed exact receipt against the current
    /// snapshot is idempotent. Unequal receipt reuse is rejected.
    ///
    /// # Errors
    ///
    /// Returns a conflict for stale state, the wrong active part, or unequal
    /// receipt reuse; returns corruption or `SQLite` errors for invalid storage.
    pub fn record_part(
        &mut self,
        snapshot: &UploadSnapshot,
        receipt: &UploadedPartReceipt,
        now_unix_ms: i64,
    ) -> Result<UploadSnapshot, CloudDriveError> {
        self.require_snapshot(snapshot)?;
        let part = snapshot
            .plan
            .parts
            .iter()
            .find(|part| part.number == receipt.number)
            .ok_or_else(|| {
                CloudDriveError::Conflict("part receipt is outside the plan".to_owned())
            })?;
        receipt.validate_for(part)?;
        let expected_digest = snapshot.state.digest()?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        require_current(&transaction, &snapshot.plan.attempt_id, &expected_digest)?;

        if let Some((stored_digest, stored_body)) = transaction
            .query_row(
                "SELECT receipt_sha256, body FROM upload_part_receipts
                 WHERE attempt_id = ?1 AND part_number = ?2",
                params![snapshot.plan.attempt_id, receipt.number],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?)),
            )
            .optional()?
        {
            let stored: PartReceiptRecord = decode_canonical("part receipt", &stored_body)?;
            if stored.receipt != *receipt || canonical_digest(&stored)? != stored_digest {
                return Err(CloudDriveError::Conflict(
                    "part number was reused for a different receipt".to_owned(),
                ));
            }
            transaction.commit()?;
            return self.load_required(&snapshot.plan.attempt_id);
        }

        if snapshot.state.state != UploadState::PartsUploading
            || snapshot.state.active_part_number != Some(receipt.number)
        {
            return Err(CloudDriveError::Conflict(
                "part receipt does not match the durable active-part marker".to_owned(),
            ));
        }
        let next = apply_transition(
            &snapshot.plan,
            &snapshot.state,
            UploadTransition::PartRecorded(receipt.number),
            now_unix_ms,
        )?;
        let receipt_record = PartReceiptRecord {
            schema: UPLOAD_PART_RECEIPT_SCHEMA.to_owned(),
            attempt_id: snapshot.plan.attempt_id.clone(),
            committed_state_revision: next.revision,
            receipt: receipt.clone(),
        };
        let receipt_digest = canonical_digest(&receipt_record)?;
        let receipt_body = canonical_bytes(&receipt_record)?;
        let mut receipts = snapshot.receipts.clone();
        receipts.push(receipt.clone());
        receipts.sort_unstable_by_key(|value| value.number);
        validate_receipt_relationships(&snapshot.plan, &next, &receipts)?;
        transaction.execute(
            "INSERT INTO upload_part_receipts
                (attempt_id, part_number, committed_state_revision, receipt_sha256,
                 body, recorded_at_unix_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                snapshot.plan.attempt_id,
                receipt.number,
                sqlite_integer(next.revision)?,
                receipt_digest,
                receipt_body,
                now_unix_ms
            ],
        )?;
        insert_state(&transaction, &next)?;
        transaction.commit()?;
        self.load_required(&snapshot.plan.attempt_id)
    }

    fn load_required(&self, attempt_id: &str) -> Result<UploadSnapshot, CloudDriveError> {
        self.load(attempt_id)?.ok_or_else(|| {
            CloudDriveError::Corrupt("committed upload attempt disappeared".to_owned())
        })
    }

    fn require_snapshot(&self, snapshot: &UploadSnapshot) -> Result<(), CloudDriveError> {
        let durable = self.load_required(&snapshot.plan.attempt_id)?;
        if durable != *snapshot {
            return Err(CloudDriveError::Conflict(
                "upload snapshot is stale or does not match durable state".to_owned(),
            ));
        }
        Ok(())
    }

    fn load_receipts(&self, plan: &UploadPlan) -> Result<Vec<PartReceiptRecord>, CloudDriveError> {
        let mut statement = self.connection.prepare(
            "SELECT part_number, committed_state_revision, receipt_sha256, body
             FROM upload_part_receipts WHERE attempt_id = ?1 ORDER BY part_number",
        )?;
        let rows = statement.query_map([&plan.attempt_id], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Vec<u8>>(3)?,
            ))
        })?;
        let mut receipts = Vec::new();
        for row in rows {
            let (number, committed_revision, stored_digest, body) = row?;
            let record: PartReceiptRecord = decode_canonical("part receipt", &body)?;
            if record.schema != UPLOAD_PART_RECEIPT_SCHEMA
                || record.attempt_id != plan.attempt_id
                || i64::from(record.receipt.number) != number
                || sqlite_integer(record.committed_state_revision)? != committed_revision
                || canonical_digest(&record)? != stored_digest
            {
                return Err(CloudDriveError::Corrupt(
                    "stored part receipt identity or digest does not match".to_owned(),
                ));
            }
            let part = plan
                .parts
                .iter()
                .find(|part| part.number == record.receipt.number)
                .ok_or_else(|| {
                    CloudDriveError::Corrupt("stored part receipt is unplanned".to_owned())
                })?;
            record.receipt.validate_for(part)?;
            receipts.push(record);
        }
        Ok(receipts)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct PartReceiptRecord {
    schema: String,
    attempt_id: String,
    committed_state_revision: u64,
    receipt: UploadedPartReceipt,
}

fn insert_state(
    transaction: &Transaction<'_>,
    state: &UploadStateRecord,
) -> Result<(), CloudDriveError> {
    let state_digest = state.digest()?;
    let body = canonical_bytes(state)?;
    transaction.execute(
        "INSERT INTO upload_states
            (attempt_id, revision, state, state_sha256, previous_state_sha256,
             body, updated_at_unix_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            state.attempt_id,
            sqlite_integer(state.revision)?,
            state_label(state.state),
            state_digest,
            state.previous_state_sha256,
            body,
            state.updated_at_unix_ms
        ],
    )?;
    Ok(())
}

fn require_current(
    transaction: &Transaction<'_>,
    attempt_id: &str,
    expected_digest: &str,
) -> Result<(), CloudDriveError> {
    let actual = transaction
        .query_row(
            "SELECT state_sha256 FROM upload_states
             WHERE attempt_id = ?1 ORDER BY revision DESC LIMIT 1",
            [attempt_id],
            |row| row.get::<_, String>(0),
        )
        .optional()?;
    if actual.as_deref() != Some(expected_digest) {
        return Err(CloudDriveError::Conflict(
            "upload snapshot is stale or missing".to_owned(),
        ));
    }
    Ok(())
}

fn validate_history(
    plan: &UploadPlan,
    history: &[UploadStateRecord],
    receipts: &[PartReceiptRecord],
) -> Result<(), CloudDriveError> {
    let first = history
        .first()
        .ok_or_else(|| CloudDriveError::Corrupt("upload history is empty".to_owned()))?;
    if *first != UploadStateRecord::initial(plan, first.updated_at_unix_ms)? {
        return Err(CloudDriveError::Corrupt(
            "upload history does not begin with the canonical planned state".to_owned(),
        ));
    }
    for pair in history.windows(2) {
        let transition = infer_transition(&pair[0], &pair[1])?;
        let expected = apply_transition(plan, &pair[0], transition, pair[1].updated_at_unix_ms)?;
        if expected != pair[1] {
            return Err(CloudDriveError::Corrupt(
                "upload history contains an illegal state transition".to_owned(),
            ));
        }
    }

    for receipt in receipts {
        let revision = usize::try_from(receipt.committed_state_revision).map_err(|error| {
            CloudDriveError::Corrupt(format!("receipt revision conversion: {error}"))
        })?;
        let previous = revision.checked_sub(1).ok_or_else(|| {
            CloudDriveError::Corrupt("part receipt points at initial state".to_owned())
        })?;
        if history
            .get(previous)
            .and_then(|state| state.active_part_number)
            != Some(receipt.receipt.number)
            || history.get(revision).is_none_or(|state| {
                state.state != UploadState::PartsUploading || state.active_part_number.is_some()
            })
        {
            return Err(CloudDriveError::Corrupt(
                "part receipt is not bound to its exact committed state revision".to_owned(),
            ));
        }
    }
    for (revision, pair) in history.windows(2).enumerate() {
        if pair[0].state == UploadState::PartsUploading
            && pair[0].active_part_number.is_some()
            && pair[1].state == UploadState::PartsUploading
            && pair[1].active_part_number.is_none()
        {
            let committed_revision = u64::try_from(revision + 1).map_err(|error| {
                CloudDriveError::Corrupt(format!("receipt revision conversion: {error}"))
            })?;
            if !receipts
                .iter()
                .any(|receipt| receipt.committed_state_revision == committed_revision)
            {
                return Err(CloudDriveError::Corrupt(
                    "part-recorded transition has no atomically bound receipt".to_owned(),
                ));
            }
        }
    }
    Ok(())
}

fn infer_transition(
    previous: &UploadStateRecord,
    next: &UploadStateRecord,
) -> Result<UploadTransition, CloudDriveError> {
    let transition = match (previous.state, next.state) {
        (UploadState::Planned, UploadState::RemotePrepared) => {
            UploadTransition::RemotePrepared(next.session.clone().ok_or_else(|| {
                CloudDriveError::Corrupt("prepared state lost session".to_owned())
            })?)
        }
        (UploadState::RemotePrepared, UploadState::PartsUploading) => {
            UploadTransition::PartsStarted
        }
        (UploadState::PartsUploading, UploadState::PartsUploading) => {
            match (previous.active_part_number, next.active_part_number) {
                (None, Some(number)) => UploadTransition::PartStarted(number),
                (Some(number), None) => UploadTransition::PartRecorded(number),
                _ => {
                    return Err(CloudDriveError::Corrupt(
                        "multipart history did not change exactly one active marker".to_owned(),
                    ));
                }
            }
        }
        (UploadState::PartsUploading, UploadState::CompletionUncertain) => {
            UploadTransition::CompletionStarted
        }
        (
            UploadState::Planned | UploadState::PartsUploading | UploadState::CompletionUncertain,
            UploadState::RemoteComplete,
        ) => UploadTransition::RemoteObserved(next.remote_object.clone().ok_or_else(|| {
            CloudDriveError::Corrupt("remote-complete state lost object evidence".to_owned())
        })?),
        (UploadState::RemoteComplete, UploadState::Verifying) => {
            UploadTransition::VerificationStarted
        }
        (UploadState::Verifying, UploadState::Verified) => {
            UploadTransition::Verified(next.verification_receipt_sha256.clone().ok_or_else(
                || CloudDriveError::Corrupt("verified state lost receipt digest".to_owned()),
            )?)
        }
        (UploadState::Verified, UploadState::ReceiptPending) => {
            UploadTransition::ReceiptPrepared(next.publication_receipt_sha256.clone().ok_or_else(
                || CloudDriveError::Corrupt("pending state lost publication digest".to_owned()),
            )?)
        }
        (UploadState::ReceiptPending, UploadState::Accepted) => {
            UploadTransition::Accepted(next.control_acceptance_sha256.clone().ok_or_else(|| {
                CloudDriveError::Corrupt("accepted state lost acceptance digest".to_owned())
            })?)
        }
        (
            UploadState::RemotePrepared
            | UploadState::PartsUploading
            | UploadState::CompletionUncertain,
            UploadState::AbandonedRemoteSession,
        ) => UploadTransition::Abandoned(next.failure.ok_or_else(|| {
            CloudDriveError::Corrupt("abandoned state lost failure class".to_owned())
        })?),
        (_, UploadState::Blocked) => UploadTransition::Blocked(next.failure.ok_or_else(|| {
            CloudDriveError::Corrupt("blocked state lost failure class".to_owned())
        })?),
        _ => {
            return Err(CloudDriveError::Corrupt(format!(
                "no legal transition from {:?} to {:?}",
                previous.state, next.state
            )));
        }
    };
    Ok(transition)
}

fn validate_receipt_relationships(
    plan: &UploadPlan,
    state: &UploadStateRecord,
    receipts: &[UploadedPartReceipt],
) -> Result<(), CloudDriveError> {
    for pair in receipts.windows(2) {
        if pair[0].number >= pair[1].number {
            return Err(CloudDriveError::Corrupt(
                "part receipts are not strictly ordered".to_owned(),
            ));
        }
    }
    if let Some(active) = state.active_part_number
        && receipts.iter().any(|receipt| receipt.number == active)
    {
        return Err(CloudDriveError::Corrupt(
            "active part already has a committed receipt".to_owned(),
        ));
    }
    if matches!(
        state.state,
        UploadState::CompletionUncertain
            | UploadState::RemoteComplete
            | UploadState::Verifying
            | UploadState::Verified
            | UploadState::ReceiptPending
            | UploadState::Accepted
    ) && receipts.len() != plan.parts.len()
        && state.session.is_some()
    {
        return Err(CloudDriveError::Corrupt(
            "multipart completion state lacks exact part-receipt coverage".to_owned(),
        ));
    }
    Ok(())
}

fn decode_canonical<T: DeserializeOwned + Serialize>(
    name: &str,
    body: &[u8],
) -> Result<T, CloudDriveError> {
    let value = serde_json::from_slice::<T>(body)
        .map_err(|error| CloudDriveError::Corrupt(format!("invalid {name} JSON: {error}")))?;
    if canonical_bytes(&value)? != body {
        return Err(CloudDriveError::Corrupt(format!(
            "stored {name} is not canonical JSON"
        )));
    }
    Ok(value)
}

const fn state_label(state: UploadState) -> &'static str {
    match state {
        UploadState::Planned => "planned",
        UploadState::RemotePrepared => "remote_prepared",
        UploadState::PartsUploading => "parts_uploading",
        UploadState::CompletionUncertain => "completion_uncertain",
        UploadState::RemoteComplete => "remote_complete",
        UploadState::Verifying => "verifying",
        UploadState::Verified => "verified",
        UploadState::ReceiptPending => "receipt_pending",
        UploadState::Accepted => "accepted",
        UploadState::AbandonedRemoteSession => "abandoned_remote_session",
        UploadState::Blocked => "blocked",
    }
}

fn sqlite_integer(value: u64) -> Result<i64, CloudDriveError> {
    i64::try_from(value)
        .map_err(|error| CloudDriveError::Journal(format!("SQLite integer overflow: {error}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ContentObjectKind, UPLOAD_PLAN_SCHEMA, UploadSession, VerificationLevel, plan_parts,
    };
    use tempfile::tempdir;

    fn plan() -> UploadPlan {
        UploadPlan {
            schema: UPLOAD_PLAN_SCHEMA.to_owned(),
            attempt_id: "corruption-test".to_owned(),
            destination_id: "fixture-drive".to_owned(),
            destination_generation: "fixture-v1".to_owned(),
            backup_set_id: "fixture-set".to_owned(),
            content_object_id: "fixture-object".to_owned(),
            object_kind: ContentObjectKind::Standalone,
            remote_key: "fixtures/object.bin".to_owned(),
            source_version: "fixture-v1".to_owned(),
            bytes: 8,
            sha256: "a".repeat(64),
            part_bytes: 4,
            parts: plan_parts(8, 4).expect("valid parts"),
            verification: VerificationLevel::FullReadback,
        }
    }

    #[test]
    fn load_rejects_a_mutated_hash_chained_body() {
        let directory = tempdir().expect("temporary directory");
        let mut journal =
            UploadJournal::open(directory.path().join("upload.sqlite")).expect("open journal");
        journal.create(&plan(), 1).expect("create plan");
        journal
            .connection
            .execute(
                "UPDATE upload_states SET body = ?1
                 WHERE attempt_id = ?2 AND revision = 0",
                params![b"{}".as_slice(), "corruption-test"],
            )
            .expect("inject local corruption");

        assert!(matches!(
            journal.load("corruption-test"),
            Err(CloudDriveError::Corrupt(_))
        ));
    }

    #[test]
    fn load_rejects_a_rehashed_illegal_transition() {
        let directory = tempdir().expect("temporary directory");
        let mut journal =
            UploadJournal::open(directory.path().join("upload.sqlite")).expect("open journal");
        let initial = journal.create(&plan(), 1).expect("create plan");
        let prepared = journal
            .transition(
                &initial,
                UploadTransition::RemotePrepared(UploadSession {
                    native_object_id: "fixture-object-id".to_owned(),
                    native_upload_id: "fixture-upload-id".to_owned(),
                    expires_at_unix_ms: None,
                }),
                2,
            )
            .expect("prepare remote");
        let mut illegal = prepared.state;
        illegal.state = UploadState::PartsUploading;
        let digest = illegal.digest().expect("state digest");
        let body = canonical_bytes(&illegal).expect("state body");
        journal
            .connection
            .execute(
                "UPDATE upload_states
                 SET state = 'parts_uploading', state_sha256 = ?1, body = ?2
                 WHERE attempt_id = ?3 AND revision = 1",
                params![digest, body, "corruption-test"],
            )
            .expect("inject rehashed transition corruption");

        assert!(matches!(
            journal.load("corruption-test"),
            Err(CloudDriveError::Corrupt(_))
        ));
    }
}
