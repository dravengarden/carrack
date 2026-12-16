use crate::adapter::{
    AdapterCapabilities, ObservedPart, RemoteStat, SessionObservation, SessionState,
};
use crate::model::{
    FailureClass, PlannedPart, RemoteObject, UploadPlan, UploadSession, UploadedPartReceipt,
    canonical_digest, validate_sha256,
};
use crate::{CloudDriveError, UPLOAD_STATE_SCHEMA};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Durable stage for one immutable upload attempt.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UploadState {
    /// The immutable plan is durable and no provider session is known.
    Planned,
    /// A provider session is durable but no part operation is active.
    RemotePrepared,
    /// Sequential multipart work is in progress.
    PartsUploading,
    /// Completion was entered before the external complete operation.
    CompletionUncertain,
    /// A stable remote object identity is durable.
    RemoteComplete,
    /// Required remote verification is in progress.
    Verifying,
    /// Verification evidence has been durably accepted locally.
    Verified,
    /// An immutable publication receipt is ready for control-plane submission.
    ReceiptPending,
    /// The control plane accepted the immutable receipt.
    Accepted,
    /// The provider session cannot be resumed safely.
    AbandonedRemoteSession,
    /// Safety policy stopped automatic progress.
    Blocked,
}

/// One append-only, hash-chained upload state revision.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UploadStateRecord {
    /// State schema identity.
    pub schema: String,
    /// Stable upload attempt identity.
    pub attempt_id: String,
    /// Zero-based append-only revision.
    pub revision: u64,
    /// Immutable upload-plan digest.
    pub plan_sha256: String,
    /// Digest of the preceding state revision.
    pub previous_state_sha256: Option<String>,
    /// Current closed state.
    pub state: UploadState,
    /// Durable provider session identity when known.
    pub session: Option<UploadSession>,
    /// Part whose external upload may currently be in flight or ambiguous.
    pub active_part_number: Option<u32>,
    /// Stable remote object evidence after completion.
    pub remote_object: Option<RemoteObject>,
    /// Terminal or retry-blocking failure class.
    pub failure: Option<FailureClass>,
    /// Accepted immutable verification receipt digest.
    pub verification_receipt_sha256: Option<String>,
    /// Immutable publication receipt digest.
    pub publication_receipt_sha256: Option<String>,
    /// Immutable control-plane acceptance receipt digest.
    pub control_acceptance_sha256: Option<String>,
    /// Local observation time in Unix milliseconds.
    pub updated_at_unix_ms: i64,
}

impl UploadStateRecord {
    pub(crate) fn initial(plan: &UploadPlan, now_unix_ms: i64) -> Result<Self, CloudDriveError> {
        let record = Self {
            schema: UPLOAD_STATE_SCHEMA.to_owned(),
            attempt_id: plan.attempt_id.clone(),
            revision: 0,
            plan_sha256: plan.digest()?,
            previous_state_sha256: None,
            state: UploadState::Planned,
            session: None,
            active_part_number: None,
            remote_object: None,
            failure: None,
            verification_receipt_sha256: None,
            publication_receipt_sha256: None,
            control_acceptance_sha256: None,
            updated_at_unix_ms: now_unix_ms,
        };
        record.validate(plan)?;
        Ok(record)
    }

    /// Returns the canonical SHA-256 identity of this state revision.
    ///
    /// # Errors
    ///
    /// Returns an error when canonical JSON encoding fails.
    pub fn digest(&self) -> Result<String, CloudDriveError> {
        canonical_digest(self)
    }

    /// Validates this state against its immutable plan.
    ///
    /// # Errors
    ///
    /// Returns an error for schema drift, invalid hash-chain metadata, or a
    /// state/evidence combination that can bypass required lifecycle stages.
    pub fn validate(&self, plan: &UploadPlan) -> Result<(), CloudDriveError> {
        plan.validate()?;
        self.validate_identity(plan)?;
        self.validate_evidence(plan)?;
        if !self.evidence_shape_is_valid() {
            return Err(CloudDriveError::Corrupt(format!(
                "evidence is not valid for upload state {:?}",
                self.state
            )));
        }
        if let Some(number) = self.active_part_number {
            let in_plan = plan.parts.iter().any(|part| part.number == number);
            if self.state != UploadState::PartsUploading || !in_plan {
                return Err(CloudDriveError::Corrupt(
                    "active part is outside the planned multipart state".to_owned(),
                ));
            }
        }
        Ok(())
    }

    fn validate_identity(&self, plan: &UploadPlan) -> Result<(), CloudDriveError> {
        if self.schema != UPLOAD_STATE_SCHEMA
            || self.attempt_id != plan.attempt_id
            || self.plan_sha256 != plan.digest()?
            || self.updated_at_unix_ms <= 0
            || (self.revision == 0) != self.previous_state_sha256.is_none()
        {
            return Err(CloudDriveError::Corrupt(
                "upload state identity, revision, or timestamp is invalid".to_owned(),
            ));
        }
        if let Some(digest) = &self.previous_state_sha256 {
            validate_sha256("previous upload-state digest", digest)?;
        }
        Ok(())
    }

    fn validate_evidence(&self, plan: &UploadPlan) -> Result<(), CloudDriveError> {
        if let Some(session) = &self.session {
            session.validate()?;
        }
        if let Some(object) = &self.remote_object {
            object.validate()?;
            if object.bytes != plan.bytes {
                return Err(CloudDriveError::Corrupt(
                    "remote object length differs from the immutable plan".to_owned(),
                ));
            }
        }
        for (name, digest) in [
            (
                "verification receipt digest",
                self.verification_receipt_sha256.as_deref(),
            ),
            (
                "publication receipt digest",
                self.publication_receipt_sha256.as_deref(),
            ),
            (
                "control acceptance digest",
                self.control_acceptance_sha256.as_deref(),
            ),
        ] {
            if let Some(digest) = digest {
                validate_sha256(name, digest)?;
            }
        }
        Ok(())
    }

    fn evidence_shape_is_valid(&self) -> bool {
        let session = self.session.is_some();
        let active = self.active_part_number.is_some();
        let remote = self.remote_object.is_some();
        let failure = self.failure.is_some();
        let verification = self.verification_receipt_sha256.is_some();
        let publication = self.publication_receipt_sha256.is_some();
        let acceptance = self.control_acceptance_sha256.is_some();
        match self.state {
            UploadState::Planned => {
                !session
                    && !active
                    && !remote
                    && !failure
                    && !verification
                    && !publication
                    && !acceptance
            }
            UploadState::RemotePrepared | UploadState::CompletionUncertain => {
                session
                    && !active
                    && !remote
                    && !failure
                    && !verification
                    && !publication
                    && !acceptance
            }
            UploadState::PartsUploading => {
                session && !remote && !failure && !verification && !publication && !acceptance
            }
            UploadState::RemoteComplete | UploadState::Verifying => {
                !active && remote && !failure && !verification && !publication && !acceptance
            }
            UploadState::Verified => {
                !active && remote && !failure && verification && !publication && !acceptance
            }
            UploadState::ReceiptPending => {
                !active && remote && !failure && verification && publication && !acceptance
            }
            UploadState::Accepted => {
                !active && remote && !failure && verification && publication && acceptance
            }
            UploadState::AbandonedRemoteSession => {
                session && !remote && failure && !verification && !publication && !acceptance
            }
            UploadState::Blocked => failure && !acceptance,
        }
    }
}

/// Typed mutation of one append-only upload state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UploadTransition {
    /// Persist a newly prepared provider session.
    RemotePrepared(UploadSession),
    /// Enter the sequential part stage.
    PartsStarted,
    /// Persist intent before one external part operation.
    PartStarted(u32),
    /// Persist a successful durable part receipt; journal-only operation.
    PartRecorded(u32),
    /// Persist intent before the external complete operation.
    CompletionStarted,
    /// Persist stable remote object evidence.
    RemoteObserved(RemoteObject),
    /// Enter required verification.
    VerificationStarted,
    /// Persist an immutable verification receipt digest.
    Verified(String),
    /// Persist an immutable publication receipt digest.
    ReceiptPrepared(String),
    /// Persist immutable control-plane acceptance evidence.
    Accepted(String),
    /// Stop an unresumable multipart session.
    Abandoned(FailureClass),
    /// Stop automatic progress without discarding accumulated evidence.
    Blocked(FailureClass),
}

/// Applies one legal state transition without external side effects.
///
/// # Errors
///
/// Returns an error for an illegal transition, invalid evidence, revision
/// overflow, or a non-positive timestamp.
pub fn apply_transition(
    plan: &UploadPlan,
    current: &UploadStateRecord,
    transition: UploadTransition,
    now_unix_ms: i64,
) -> Result<UploadStateRecord, CloudDriveError> {
    current.validate(plan)?;
    if now_unix_ms <= 0 || now_unix_ms < current.updated_at_unix_ms {
        return Err(CloudDriveError::Journal(
            "upload-state timestamp must be positive and monotonic".to_owned(),
        ));
    }
    let mut next = current.clone();
    next.revision = current
        .revision
        .checked_add(1)
        .ok_or_else(|| CloudDriveError::Journal("upload-state revision overflow".to_owned()))?;
    next.previous_state_sha256 = Some(current.digest()?);
    next.updated_at_unix_ms = now_unix_ms;

    match transition {
        UploadTransition::RemotePrepared(session) if current.state == UploadState::Planned => {
            next.state = UploadState::RemotePrepared;
            next.session = Some(session);
        }
        UploadTransition::PartsStarted if current.state == UploadState::RemotePrepared => {
            next.state = UploadState::PartsUploading;
        }
        UploadTransition::PartStarted(number)
            if current.state == UploadState::PartsUploading
                && current.active_part_number.is_none() =>
        {
            next.active_part_number = Some(number);
        }
        UploadTransition::PartRecorded(number)
            if current.state == UploadState::PartsUploading
                && current.active_part_number == Some(number) =>
        {
            next.active_part_number = None;
        }
        UploadTransition::CompletionStarted
            if current.state == UploadState::PartsUploading
                && current.active_part_number.is_none() =>
        {
            next.state = UploadState::CompletionUncertain;
        }
        UploadTransition::RemoteObserved(object)
            if matches!(
                current.state,
                UploadState::Planned
                    | UploadState::PartsUploading
                    | UploadState::CompletionUncertain
            ) && current.active_part_number.is_none() =>
        {
            next.state = UploadState::RemoteComplete;
            next.remote_object = Some(object);
        }
        UploadTransition::VerificationStarted if current.state == UploadState::RemoteComplete => {
            next.state = UploadState::Verifying;
        }
        UploadTransition::Verified(digest) if current.state == UploadState::Verifying => {
            validate_sha256("verification receipt digest", &digest)?;
            next.state = UploadState::Verified;
            next.verification_receipt_sha256 = Some(digest);
        }
        UploadTransition::ReceiptPrepared(digest) if current.state == UploadState::Verified => {
            validate_sha256("publication receipt digest", &digest)?;
            next.state = UploadState::ReceiptPending;
            next.publication_receipt_sha256 = Some(digest);
        }
        UploadTransition::Accepted(digest) if current.state == UploadState::ReceiptPending => {
            validate_sha256("control acceptance digest", &digest)?;
            next.state = UploadState::Accepted;
            next.control_acceptance_sha256 = Some(digest);
        }
        UploadTransition::Abandoned(failure)
            if matches!(
                current.state,
                UploadState::RemotePrepared
                    | UploadState::PartsUploading
                    | UploadState::CompletionUncertain
            ) =>
        {
            next.state = UploadState::AbandonedRemoteSession;
            next.active_part_number = None;
            next.failure = Some(failure);
        }
        UploadTransition::Blocked(failure)
            if !matches!(
                current.state,
                UploadState::Accepted | UploadState::AbandonedRemoteSession | UploadState::Blocked
            ) =>
        {
            next.state = UploadState::Blocked;
            next.active_part_number = None;
            next.failure = Some(failure);
        }
        transition => {
            return Err(CloudDriveError::Conflict(format!(
                "transition {transition:?} is not legal from {:?}",
                current.state
            )));
        }
    }
    next.validate(plan)?;
    Ok(next)
}

/// Bounded external observations supplied to a pure recovery decision.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecoveryContext {
    /// Current Unix time for local expiry checks.
    pub now_unix_ms: i64,
    /// Optional authoritative multipart-session observation.
    pub session: Option<SessionObservation>,
    /// Optional exact-key object stat.
    pub remote: Option<RemoteStat>,
}

/// Exactly one safe next action selected by recovery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecoveryAction {
    /// Prepare or refuse one deterministic remote key.
    Prepare,
    /// Persist entry into multipart work.
    MarkPartsUploading,
    /// Inspect the durable provider session.
    InspectSession,
    /// Persist intent before uploading this part.
    MarkPartStarted(PlannedPart),
    /// Upload the already-marked exact part.
    UploadPart(PlannedPart),
    /// Hash the local range and compare it with an authoritative observed part.
    ValidateObservedPart {
        /// Immutable planned local range.
        planned: PlannedPart,
        /// Exact provider observation.
        observed: ObservedPart,
    },
    /// Persist intent before the external complete call.
    MarkCompletionUncertain,
    /// Complete the exact multipart session from durable receipts.
    Complete,
    /// Stat the deterministic remote key.
    StatRemote,
    /// Persist the provider object before verification.
    AdoptRemoteObject(RemoteObject),
    /// Enter verification.
    MarkVerification,
    /// Execute the frozen verification policy.
    VerifyRemote,
    /// Build and durably retain an immutable publication receipt.
    PrepareReceipt,
    /// Submit the immutable receipt to the control plane.
    SubmitReceipt,
    /// No automatic work remains.
    Finished,
    /// Stop an unresumable provider session.
    Abandon(FailureClass),
    /// Stop automatic work because safety cannot be proven.
    Block(FailureClass),
}

/// Selects one deterministic crash-recovery action.
///
/// The caller must persist every `Mark*` action before performing its external
/// side effect. An active part is never retried after an ambiguous result
/// unless authoritative listing proves absence or the frozen capability says
/// an exact retry is idempotent.
///
/// # Errors
///
/// Returns an error when durable or observed evidence is malformed.
pub fn decide_recovery(
    plan: &UploadPlan,
    state: &UploadStateRecord,
    receipts: &[UploadedPartReceipt],
    capabilities: &AdapterCapabilities,
    context: &RecoveryContext,
) -> Result<RecoveryAction, CloudDriveError> {
    state.validate(plan)?;
    capabilities.validate_for(plan)?;
    let receipts = validate_receipts(plan, receipts)?;
    if context.now_unix_ms <= 0 {
        return Err(CloudDriveError::InvalidAdapter(
            "recovery observation time must be positive".to_owned(),
        ));
    }

    match state.state {
        UploadState::Planned => Ok(RecoveryAction::Prepare),
        UploadState::RemotePrepared => Ok(RecoveryAction::MarkPartsUploading),
        UploadState::PartsUploading => decide_parts(plan, state, &receipts, capabilities, context),
        UploadState::CompletionUncertain => decide_completion(plan, state, capabilities, context),
        UploadState::RemoteComplete => Ok(RecoveryAction::MarkVerification),
        UploadState::Verifying => Ok(RecoveryAction::VerifyRemote),
        UploadState::Verified => Ok(RecoveryAction::PrepareReceipt),
        UploadState::ReceiptPending => Ok(RecoveryAction::SubmitReceipt),
        UploadState::Accepted | UploadState::AbandonedRemoteSession | UploadState::Blocked => {
            Ok(RecoveryAction::Finished)
        }
    }
}

fn decide_parts(
    plan: &UploadPlan,
    state: &UploadStateRecord,
    receipts: &BTreeMap<u32, &UploadedPartReceipt>,
    capabilities: &AdapterCapabilities,
    context: &RecoveryContext,
) -> Result<RecoveryAction, CloudDriveError> {
    let session = state.session.as_ref().ok_or_else(|| {
        CloudDriveError::Corrupt("multipart state has no durable session".to_owned())
    })?;
    if session
        .expires_at_unix_ms
        .is_some_and(|expires| expires <= context.now_unix_ms)
    {
        return Ok(RecoveryAction::Abandon(FailureClass::MultipartSessionLost));
    }

    if let Some(observation) = &context.session {
        validate_observation(plan, observation)?;
        match observation.state {
            SessionState::Expired => {
                return Ok(RecoveryAction::Abandon(FailureClass::MultipartSessionLost));
            }
            SessionState::Completed => return Ok(RecoveryAction::StatRemote),
            SessionState::Active => {}
        }
    } else if state.active_part_number.is_some()
        && capabilities.authoritative_part_listing.is_supported()
    {
        return Ok(RecoveryAction::InspectSession);
    }

    if let Some(active) = state.active_part_number {
        let planned = plan
            .parts
            .iter()
            .find(|part| part.number == active)
            .cloned()
            .ok_or_else(|| CloudDriveError::Corrupt("active part is not planned".to_owned()))?;
        if receipts.contains_key(&active) {
            return Err(CloudDriveError::Corrupt(
                "active part already has a durable receipt".to_owned(),
            ));
        }
        if let Some(observation) = &context.session {
            if let Some(observed) = observation.parts.iter().find(|part| part.number == active) {
                if capabilities.listed_part_sha256.is_supported() && observed.sha256.is_some() {
                    return Ok(RecoveryAction::ValidateObservedPart {
                        planned,
                        observed: observed.clone(),
                    });
                }
                if capabilities.idempotent_part_upload.is_supported() {
                    return Ok(RecoveryAction::UploadPart(planned));
                }
                return Ok(RecoveryAction::Block(FailureClass::MultipartSessionLost));
            }
            return Ok(RecoveryAction::UploadPart(planned));
        }
        if capabilities.idempotent_part_upload.is_supported() {
            return Ok(RecoveryAction::UploadPart(planned));
        }
        return Ok(RecoveryAction::Block(FailureClass::MultipartSessionLost));
    }

    if let Some(observation) = &context.session {
        for observed in &observation.parts {
            let Some(receipt) = receipts.get(&observed.number) else {
                return Ok(RecoveryAction::Block(FailureClass::MultipartSessionLost));
            };
            if observed.bytes != receipt.bytes
                || observed
                    .sha256
                    .as_ref()
                    .is_some_and(|digest| digest != &receipt.sha256)
                || observed
                    .provider_part_identity
                    .as_ref()
                    .is_some_and(|identity| {
                        receipt.provider_part_identity.as_ref() != Some(identity)
                    })
            {
                return Ok(RecoveryAction::Block(FailureClass::RemoteBytesCorrupt));
            }
        }
        if capabilities.authoritative_part_listing.is_supported() {
            for receipt in receipts.values() {
                if !observation
                    .parts
                    .iter()
                    .any(|part| part.number == receipt.number)
                {
                    return Ok(RecoveryAction::Block(FailureClass::MultipartSessionLost));
                }
            }
        }
    }

    if let Some(part) = plan
        .parts
        .iter()
        .find(|part| !receipts.contains_key(&part.number))
    {
        return Ok(RecoveryAction::MarkPartStarted(part.clone()));
    }
    Ok(RecoveryAction::MarkCompletionUncertain)
}

fn decide_completion(
    plan: &UploadPlan,
    state: &UploadStateRecord,
    capabilities: &AdapterCapabilities,
    context: &RecoveryContext,
) -> Result<RecoveryAction, CloudDriveError> {
    let session = state.session.as_ref().ok_or_else(|| {
        CloudDriveError::Corrupt("completion state has no durable session".to_owned())
    })?;
    if let Some(remote) = &context.remote {
        return match remote {
            RemoteStat::Absent => {
                let expired = session
                    .expires_at_unix_ms
                    .is_some_and(|expires| expires <= context.now_unix_ms)
                    || context
                        .session
                        .as_ref()
                        .is_some_and(|value| value.state == SessionState::Expired);
                if expired {
                    Ok(RecoveryAction::Abandon(FailureClass::MultipartSessionLost))
                } else if capabilities.idempotent_complete.is_supported() {
                    Ok(RecoveryAction::Complete)
                } else {
                    Ok(RecoveryAction::Block(FailureClass::MultipartSessionLost))
                }
            }
            RemoteStat::Mismatch => Ok(RecoveryAction::Block(FailureClass::RemoteCollision)),
            RemoteStat::Present(object) => {
                object.validate()?;
                if object.bytes == plan.bytes && object.native_id == session.native_object_id {
                    Ok(RecoveryAction::AdoptRemoteObject(object.clone()))
                } else {
                    Ok(RecoveryAction::Block(FailureClass::RemoteCollision))
                }
            }
        };
    }
    Ok(RecoveryAction::StatRemote)
}

fn validate_receipts<'a>(
    plan: &UploadPlan,
    receipts: &'a [UploadedPartReceipt],
) -> Result<BTreeMap<u32, &'a UploadedPartReceipt>, CloudDriveError> {
    let mut by_number = BTreeMap::new();
    for receipt in receipts {
        let part = plan
            .parts
            .iter()
            .find(|part| part.number == receipt.number)
            .ok_or_else(|| {
                CloudDriveError::Corrupt(format!(
                    "part receipt {} is outside the immutable plan",
                    receipt.number
                ))
            })?;
        receipt.validate_for(part)?;
        if by_number.insert(receipt.number, receipt).is_some() {
            return Err(CloudDriveError::Corrupt(format!(
                "duplicate part receipt {}",
                receipt.number
            )));
        }
    }
    Ok(by_number)
}

fn validate_observation(
    plan: &UploadPlan,
    observation: &SessionObservation,
) -> Result<(), CloudDriveError> {
    let mut previous = 0_u32;
    for observed in &observation.parts {
        let part = plan
            .parts
            .iter()
            .find(|part| part.number == observed.number)
            .ok_or_else(|| {
                CloudDriveError::InvalidAdapter(format!(
                    "provider observed unplanned part {}",
                    observed.number
                ))
            })?;
        if observed.number <= previous || observed.bytes != part.length {
            return Err(CloudDriveError::InvalidAdapter(
                "provider parts are unordered, duplicated, or have the wrong length".to_owned(),
            ));
        }
        if let Some(digest) = &observed.sha256 {
            validate_sha256("observed part sha256", digest)?;
        }
        previous = observed.number;
    }
    Ok(())
}
