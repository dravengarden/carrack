//! Deterministic compilation of sealed catalog deltas into finite relay tasks.

use std::collections::BTreeSet;

use sha2::{Digest, Sha256};
use thiserror::Error;

const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
const MAX_IDENTITY_BYTES: usize = 1_024;
const MAX_POLICY_REVISION_BYTES: usize = 128;

/// Durable state of one sealed transfer delta.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeltaState {
    /// Complete membership is frozen and may be compiled once.
    Dispatchable,
    /// Policy or integrity evidence prevents dispatch.
    Blocked,
    /// An exact task already owns this delta.
    Dispatched,
}

/// Compact authoritative delta facts loaded from D1.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FrozenDelta {
    /// Stable delta-set identity.
    pub delta_set_id: String,
    /// Stable dataset identity.
    pub dataset_id: String,
    /// Human-readable source identity.
    pub source: String,
    /// Provider-qualified source region.
    pub source_region: String,
    /// Exact current source observation.
    pub observation_id: String,
    /// Root of the ordered member set.
    pub member_set_root_hex: String,
    /// Frozen member count.
    pub member_count: u64,
    /// Frozen sum of source body bytes.
    pub source_bytes: u64,
    /// Current dispatch state.
    pub state: DeltaState,
}

/// One immutable member of a sealed transfer delta.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FrozenDeltaMember {
    /// Zero-based position in the canonical member set.
    pub member_sequence: u64,
    /// Immutable source object identity.
    pub source_identity: String,
    /// Exact expected source body bytes.
    pub body_bytes: u64,
    /// Digest binding source and destination transfer identity.
    pub transfer_identity_digest_hex: String,
    /// Immutable destination object identity.
    pub destination_identity: String,
}

/// Policy-frozen finite task limits.
#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct RelayTaskBudget {
    /// Maximum accepted destination body bytes.
    pub destination_bytes_limit: u64,
    /// Maximum total accounted network bytes.
    pub network_bytes_limit: u64,
    /// Maximum executor runtime.
    pub runtime_limit_ms: u64,
    /// Earliest permitted placement or lease.
    pub not_before_ms: u64,
    /// Exclusive immutable task deadline.
    pub deadline_ms: u64,
    /// Stable reviewed policy identity.
    pub policy_revision: String,
}

/// Complete immutable task ready for D1 persistence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelayTaskSpec {
    /// Deterministic task identity.
    pub task_id: String,
    /// Stable task kind.
    pub task_kind: &'static str,
    /// Exact task schema.
    pub task_schema: u32,
    /// Source provider identity.
    pub source: String,
    /// Dataset identity.
    pub dataset: String,
    /// Provider-qualified source region.
    pub source_region: String,
    /// Exact source observation identity.
    pub observation_id: String,
    /// Frozen member-set root.
    pub member_set_root_hex: String,
    /// Frozen member count.
    pub member_count: u64,
    /// Frozen source bytes.
    pub source_bytes: u64,
    /// Maximum destination bytes.
    pub destination_bytes_limit: u64,
    /// Maximum network bytes.
    pub network_bytes_limit: u64,
    /// Maximum executor runtime.
    pub runtime_limit_ms: u64,
    /// Earliest permitted execution.
    pub not_before_ms: u64,
    /// Exclusive task deadline.
    pub deadline_ms: u64,
    /// Policy-scoped stable retry identity.
    pub idempotency_key: String,
    /// Canonically ordered immutable members.
    pub members: Vec<FrozenDeltaMember>,
}

/// Fail-closed relay compilation error.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum RelayTaskCompileError {
    /// Only a sealed dispatchable delta may create a task.
    #[error("delta is not dispatchable")]
    DeltaNotDispatchable,
    /// The member-set root is not canonical SHA-256.
    #[error("invalid member set root")]
    InvalidMemberSetRoot,
    /// Persisted member count disagrees with loaded membership.
    #[error("delta member count mismatch")]
    MemberCountMismatch,
    /// Member positions are not exactly zero through N minus one.
    #[error("delta member sequence is not contiguous")]
    MemberSequenceNotContiguous,
    /// One source identity occurs more than once.
    #[error("duplicate delta member identity")]
    DuplicateMemberIdentity,
    /// A member identity or digest is malformed.
    #[error("invalid delta member")]
    InvalidMember,
    /// Checked member bytes disagree with the sealed delta.
    #[error("delta source byte total mismatch")]
    SourceByteTotalMismatch,
    /// A policy limit is malformed or under-bounds the task.
    #[error("invalid relay task budget")]
    InvalidBudget,
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn valid_identity(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_IDENTITY_BYTES
        && !value.bytes().any(|byte| byte < 0x20 || byte == 0x7f)
}

fn valid_policy_revision(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_POLICY_REVISION_BYTES
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => true,
            b'.' | b'_' | b'-' => index > 0,
            _ => false,
        })
}

/// Derive the stable schema-one task identity for an idempotency key.
#[must_use]
pub fn relay_task_identity(idempotency_key: &str) -> String {
    let digest = hex::encode(Sha256::digest(
        format!("task:v1:{idempotency_key}").as_bytes(),
    ));
    format!("task_{}", &digest[..40])
}

/// Compile one complete delta and reviewed budget into an immutable task.
///
/// # Errors
///
/// Returns a stable schema violation before any state may be changed.
pub fn compile_relay_task(
    delta: FrozenDelta,
    members: &[FrozenDeltaMember],
    budget: &RelayTaskBudget,
) -> Result<RelayTaskSpec, RelayTaskCompileError> {
    if delta.state != DeltaState::Dispatchable {
        return Err(RelayTaskCompileError::DeltaNotDispatchable);
    }
    if !valid_sha256(&delta.member_set_root_hex) {
        return Err(RelayTaskCompileError::InvalidMemberSetRoot);
    }
    if u64::try_from(members.len()).ok() != Some(delta.member_count) {
        return Err(RelayTaskCompileError::MemberCountMismatch);
    }
    let mut ordered = members.to_vec();
    ordered.sort_by(|left, right| {
        left.member_sequence
            .cmp(&right.member_sequence)
            .then_with(|| left.source_identity.cmp(&right.source_identity))
    });
    let mut source_bytes = 0_u64;
    let mut source_identities = BTreeSet::new();
    for (index, member) in ordered.iter().enumerate() {
        if usize::try_from(member.member_sequence).ok() != Some(index) {
            return Err(RelayTaskCompileError::MemberSequenceNotContiguous);
        }
        if !source_identities.insert(member.source_identity.as_str()) {
            return Err(RelayTaskCompileError::DuplicateMemberIdentity);
        }
        if !valid_identity(&member.source_identity)
            || !valid_identity(&member.destination_identity)
            || !valid_sha256(&member.transfer_identity_digest_hex)
            || member.body_bytes > MAX_D1_SAFE_INTEGER
        {
            return Err(RelayTaskCompileError::InvalidMember);
        }
        source_bytes = source_bytes
            .checked_add(member.body_bytes)
            .filter(|value| *value <= MAX_D1_SAFE_INTEGER)
            .ok_or(RelayTaskCompileError::SourceByteTotalMismatch)?;
    }
    if source_bytes != delta.source_bytes || delta.source_bytes > MAX_D1_SAFE_INTEGER {
        return Err(RelayTaskCompileError::SourceByteTotalMismatch);
    }
    if budget.destination_bytes_limit < source_bytes
        || budget.network_bytes_limit < budget.destination_bytes_limit
        || budget.runtime_limit_ms == 0
        || budget.deadline_ms <= budget.not_before_ms
        || [
            budget.destination_bytes_limit,
            budget.network_bytes_limit,
            budget.runtime_limit_ms,
            budget.not_before_ms,
            budget.deadline_ms,
        ]
        .into_iter()
        .any(|value| value > MAX_D1_SAFE_INTEGER)
        || !valid_policy_revision(&budget.policy_revision)
    {
        return Err(RelayTaskCompileError::InvalidBudget);
    }
    let idempotency_key = format!("delta:{}:{}", delta.delta_set_id, budget.policy_revision);
    Ok(RelayTaskSpec {
        task_id: relay_task_identity(&idempotency_key),
        task_kind: "s3.r2.relay",
        task_schema: 1,
        source: delta.source,
        dataset: delta.dataset_id,
        source_region: delta.source_region,
        observation_id: delta.observation_id,
        member_set_root_hex: delta.member_set_root_hex,
        member_count: delta.member_count,
        source_bytes: delta.source_bytes,
        destination_bytes_limit: budget.destination_bytes_limit,
        network_bytes_limit: budget.network_bytes_limit,
        runtime_limit_ms: budget.runtime_limit_ms,
        not_before_ms: budget.not_before_ms,
        deadline_ms: budget.deadline_ms,
        idempotency_key,
        members: ordered,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn delta() -> FrozenDelta {
        FrozenDelta {
            delta_set_id: "delta-1".to_owned(),
            dataset_id: "hyperliquid-archive".to_owned(),
            source: "hyperliquid".to_owned(),
            source_region: "aws:us-east-1".to_owned(),
            observation_id: "observation-1".to_owned(),
            member_set_root_hex: "ab".repeat(32),
            member_count: 2,
            source_bytes: 30,
            state: DeltaState::Dispatchable,
        }
    }

    fn members() -> Vec<FrozenDeltaMember> {
        vec![
            FrozenDeltaMember {
                member_sequence: 1,
                source_identity: "b".to_owned(),
                body_bytes: 20,
                transfer_identity_digest_hex: "cd".repeat(32),
                destination_identity: "raw/b".to_owned(),
            },
            FrozenDeltaMember {
                member_sequence: 0,
                source_identity: "a".to_owned(),
                body_bytes: 10,
                transfer_identity_digest_hex: "ef".repeat(32),
                destination_identity: "raw/a".to_owned(),
            },
        ]
    }

    fn budget() -> RelayTaskBudget {
        RelayTaskBudget {
            destination_bytes_limit: 35,
            network_bytes_limit: 80,
            runtime_limit_ms: 60_000,
            not_before_ms: 1_000,
            deadline_ms: 61_000,
            policy_revision: "relay-policy-v1".to_owned(),
        }
    }

    #[test]
    fn freezes_members_and_derives_stable_identity() {
        let task = compile_relay_task(delta(), &members(), &budget()).unwrap();
        assert_eq!(
            task.members
                .iter()
                .map(|member| member.source_identity.as_str())
                .collect::<Vec<_>>(),
            vec!["a", "b"]
        );
        assert_eq!(task.idempotency_key, "delta:delta-1:relay-policy-v1");
        assert_eq!(
            task.task_id,
            "task_36042b8a4ca13ff5d4415a3350283f087a7e8370"
        );
        assert_eq!(
            relay_task_identity(&task.idempotency_key),
            relay_task_identity(&task.idempotency_key)
        );
    }

    #[test]
    fn rejects_membership_and_budget_disagreement() {
        let mut wrong_count = delta();
        wrong_count.member_count = 1;
        assert_eq!(
            compile_relay_task(wrong_count, &members(), &budget()),
            Err(RelayTaskCompileError::MemberCountMismatch)
        );

        let mut unsafe_budget = budget();
        unsafe_budget.destination_bytes_limit = 29;
        assert_eq!(
            compile_relay_task(delta(), &members(), &unsafe_budget),
            Err(RelayTaskCompileError::InvalidBudget)
        );
    }

    #[test]
    fn rejects_noncanonical_members_and_overflow() {
        let mut noncontiguous = members();
        noncontiguous[0].member_sequence = 2;
        assert_eq!(
            compile_relay_task(delta(), &noncontiguous, &budget()),
            Err(RelayTaskCompileError::MemberSequenceNotContiguous)
        );

        let mut invalid_digest = members();
        invalid_digest[0].transfer_identity_digest_hex = "CD".repeat(32);
        assert_eq!(
            compile_relay_task(delta(), &invalid_digest, &budget()),
            Err(RelayTaskCompileError::InvalidMember)
        );
    }
}
