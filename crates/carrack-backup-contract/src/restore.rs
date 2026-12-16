use crate::hash::{body_sha256, canonical_bytes};
use crate::model::{invalid, validate_identifier, validate_sha256};
use crate::{
    AcceptedPredecessorReplica, ContentObjectKind, ContractError,
    INCREMENTAL_PRODUCTION_RESTORE_AUTHORITY_SCHEMA, PRODUCTION_RESTORE_AUTHORITY_SCHEMA,
    ReplicaContentAuthorityArtifact, ReplicaContentPlanArtifact, ReplicaIndexReceiptPage,
    ReplicaIndexReceiptPageArtifact, ReplicaPublishResultArtifact, compile_content_receipt_pages,
    compile_replica_index_receipt_pages, decode_replica_content_authority,
    summarize_content_receipt_pages, summarize_replica_index_receipt_pages,
    validate_content_receipt_page, validate_replica_index_receipt_page,
};
use serde::{Deserialize, Serialize};

/// Binding from a bounded restore manifest to complete remote data authority.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProductionRestoreContentAuthority {
    /// SHA-256 of exact canonical `replica-content-authority.json` bytes.
    pub sha256: String,
    /// Exact canonical authority byte length.
    pub bytes: u64,
    /// Root over all complete unique remote data identities.
    pub remote_identity_root: String,
    /// Exact unique remote data-object count.
    pub content_object_count: u64,
    /// Exact complete stored byte total.
    pub total_stored_bytes: u64,
}

/// Locally sealed control-plane authority needed for one verified restore.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProductionRestoreAuthority {
    /// Restore-authority schema identity.
    pub schema: String,
    /// Exact accepted D1 replica-plan identity.
    pub backup_replica_plan_id: String,
    /// Terminal publish task that created the verified replica.
    pub publish_task_id: String,
    /// Exact terminal publish attempt.
    pub publish_attempt: u64,
    /// Canonical production content-plan digest.
    pub contract_digest: String,
    /// Canonical bounded terminal result digest.
    pub publish_result_digest: String,
    /// Root over exact bounded content-receipt pages.
    pub content_receipt_manifest_root: String,
    /// Exact number of content-receipt pages in the local authority.
    pub content_receipt_page_count: u64,
    /// Exact number of verified content-object receipts.
    pub content_receipt_count: u64,
    /// Root over exact bounded replica-index receipt pages.
    pub replica_index_receipt_manifest_root: String,
    /// Exact number of replica-index receipt pages in the local authority.
    pub replica_index_receipt_page_count: u64,
    /// Exact number of verified replica-index object receipts.
    pub replica_index_receipt_count: u64,
    /// Exact remote replica-root body digest.
    pub replica_index_root_sha256: String,
    /// Complete remote data authority required by an incremental replica.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replica_content_authority: Option<ProductionRestoreContentAuthority>,
}

/// Canonical restore authority and its content-addressed identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProductionRestoreAuthorityArtifact {
    /// Parsed and fully validated authority manifest.
    pub authority: ProductionRestoreAuthority,
    /// Exact canonical compact JSON bytes.
    pub body: Vec<u8>,
    /// SHA-256 of exact manifest bytes.
    pub sha256: String,
}

/// Compiles one sealed local restore authority from D1-verified evidence pages.
///
/// # Errors
///
/// Returns an error for an invalid identity, non-contiguous or incomplete
/// receipt coverage, page recompilation drift, or any terminal-result mismatch.
pub fn compile_production_restore_authority(
    plan: &ReplicaContentPlanArtifact,
    result: &ReplicaPublishResultArtifact,
    backup_replica_plan_id: &str,
    publish_task_id: &str,
    publish_attempt: u64,
    content_pages: &[crate::ContentReceiptPage],
    index_pages: &[ReplicaIndexReceiptPage],
) -> Result<ProductionRestoreAuthorityArtifact, ContractError> {
    if plan.plan.predecessor.is_some() {
        return invalid("incremental restore requires complete replica content authority");
    }
    compile_restore_authority(
        plan,
        result,
        backup_replica_plan_id,
        publish_task_id,
        publish_attempt,
        content_pages,
        index_pages,
        None,
    )
}

/// Compiles a sealed incremental restore authority with all inherited data.
///
/// # Errors
///
/// Returns an error unless the canonical flattened content authority is bound
/// to this exact successor result and contains every newly published data
/// object in addition to its inherited objects.
#[expect(
    clippy::too_many_arguments,
    reason = "restore authority explicitly binds the publish attempt and all evidence classes"
)]
pub fn compile_incremental_production_restore_authority(
    plan: &ReplicaContentPlanArtifact,
    result: &ReplicaPublishResultArtifact,
    backup_replica_plan_id: &str,
    publish_task_id: &str,
    publish_attempt: u64,
    content_pages: &[crate::ContentReceiptPage],
    index_pages: &[ReplicaIndexReceiptPage],
    content_authority: &ReplicaContentAuthorityArtifact,
) -> Result<ProductionRestoreAuthorityArtifact, ContractError> {
    if plan.plan.predecessor.is_none() {
        return invalid("initial restore authority must not carry inherited content");
    }
    let flattened = &content_authority.authority;
    if flattened.contract_digest != plan.sha256
        || flattened.publish_result_digest != result.sha256
        || flattened.replica_root_sha256 != result.result.replica_index_root_sha256
        || body_sha256(&content_authority.body) != content_authority.sha256
    {
        return invalid("restore content authority is not bound to the exact successor result");
    }
    let receipts = content_pages
        .iter()
        .flat_map(|page| page.receipts.iter())
        .collect::<Vec<_>>();
    for (sequence, object) in plan.plan.content_objects.iter().enumerate() {
        if !matches!(
            object.kind,
            ContentObjectKind::Standalone | ContentObjectKind::Extent | ContentObjectKind::Pack
        ) {
            continue;
        }
        let receipt = receipts
            .get(sequence)
            .filter(|receipt| usize::try_from(receipt.object_sequence).ok() == Some(sequence))
            .ok_or_else(|| {
                ContractError::Invalid(
                    "incremental restore current data receipt coverage drifted".to_owned(),
                )
            })?;
        if !flattened.objects.iter().any(|authority| {
            authority.stored_sha256 == object.stored_sha256
                && authority.stored_bytes == object.stored_bytes
                && authority.remote_object_id == receipt.remote_object_id
                && authority.provider_version == receipt.provider_version
                && authority.remote_identity_digest == receipt.remote_identity_digest
        }) {
            return invalid("restore content authority omitted a current data object");
        }
    }
    compile_restore_authority(
        plan,
        result,
        backup_replica_plan_id,
        publish_task_id,
        publish_attempt,
        content_pages,
        index_pages,
        Some(ProductionRestoreContentAuthority {
            sha256: content_authority.sha256.clone(),
            bytes: u64::try_from(content_authority.body.len()).map_err(|error| {
                ContractError::Invalid(format!("restore content authority bytes: {error}"))
            })?,
            remote_identity_root: flattened.remote_identity_root.clone(),
            content_object_count: flattened.content_object_count,
            total_stored_bytes: flattened.total_stored_bytes,
        }),
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "restore authority explicitly binds the publish attempt and all evidence classes"
)]
fn compile_restore_authority(
    plan: &ReplicaContentPlanArtifact,
    result: &ReplicaPublishResultArtifact,
    backup_replica_plan_id: &str,
    publish_task_id: &str,
    publish_attempt: u64,
    content_pages: &[crate::ContentReceiptPage],
    index_pages: &[ReplicaIndexReceiptPage],
    replica_content_authority: Option<ProductionRestoreContentAuthority>,
) -> Result<ProductionRestoreAuthorityArtifact, ContractError> {
    validate_identifier("backup replica plan id", backup_replica_plan_id)?;
    validate_identifier("publish task id", publish_task_id)?;
    if publish_attempt == 0 || result.result.contract_digest != plan.sha256 {
        return invalid("restore authority is not bound to the exact publish attempt");
    }

    let content_artifacts = content_pages
        .iter()
        .map(|page| validate_content_receipt_page(plan, page))
        .collect::<Result<Vec<_>, _>>()?;
    let content_receipts = content_pages
        .iter()
        .flat_map(|page| page.receipts.iter().cloned())
        .collect::<Vec<_>>();
    if compile_content_receipt_pages(plan, &content_receipts)? != content_artifacts {
        return invalid("restore content receipt pages are not exact canonical coverage");
    }
    let content_descriptors = content_artifacts
        .iter()
        .map(|page| page.descriptor.clone())
        .collect::<Vec<_>>();
    let content_summary = summarize_content_receipt_pages(plan, &content_descriptors)?;

    let index_artifacts = index_pages
        .iter()
        .map(|page| validate_replica_index_receipt_page(plan, page))
        .collect::<Result<Vec<ReplicaIndexReceiptPageArtifact>, _>>()?;
    let index_receipts = index_pages
        .iter()
        .flat_map(|page| page.receipts.iter().cloned())
        .collect::<Vec<_>>();
    if compile_replica_index_receipt_pages(plan, &index_receipts)? != index_artifacts {
        return invalid("restore replica-index receipt pages are not exact canonical coverage");
    }
    let index_descriptors = index_artifacts
        .iter()
        .map(|page| page.descriptor.clone())
        .collect::<Vec<_>>();
    let index_summary = summarize_replica_index_receipt_pages(&index_descriptors)?;

    if content_summary.root != result.result.content_receipt_manifest_root
        || content_summary.page_count != result.result.content_receipt_page_count
        || content_summary.receipt_count != result.result.content_receipt_count
        || index_summary.root != result.result.replica_index_receipt_manifest_root
        || index_summary.receipt_count != result.result.replica_index_receipt_count
    {
        return invalid("restore receipt authority disagrees with the terminal publish result");
    }
    let authority = ProductionRestoreAuthority {
        schema: if replica_content_authority.is_some() {
            INCREMENTAL_PRODUCTION_RESTORE_AUTHORITY_SCHEMA.to_owned()
        } else {
            PRODUCTION_RESTORE_AUTHORITY_SCHEMA.to_owned()
        },
        backup_replica_plan_id: backup_replica_plan_id.to_owned(),
        publish_task_id: publish_task_id.to_owned(),
        publish_attempt,
        contract_digest: plan.sha256.clone(),
        publish_result_digest: result.sha256.clone(),
        content_receipt_manifest_root: content_summary.root,
        content_receipt_page_count: content_summary.page_count,
        content_receipt_count: content_summary.receipt_count,
        replica_index_receipt_manifest_root: index_summary.root,
        replica_index_receipt_page_count: index_summary.page_count,
        replica_index_receipt_count: index_summary.receipt_count,
        replica_index_root_sha256: result.result.replica_index_root_sha256.clone(),
        replica_content_authority,
    };
    let body = canonical_bytes(&authority)?;
    let sha256 = body_sha256(&body);
    Ok(ProductionRestoreAuthorityArtifact {
        authority,
        body,
        sha256,
    })
}

/// Strictly decodes exact canonical restore-authority bytes and all evidence.
///
/// # Errors
///
/// Returns an error for malformed, non-canonical, incomplete, or mismatched
/// authority bytes and receipt pages.
pub fn decode_production_restore_authority(
    plan: &ReplicaContentPlanArtifact,
    result: &ReplicaPublishResultArtifact,
    body: &[u8],
    content_pages: &[crate::ContentReceiptPage],
    index_pages: &[ReplicaIndexReceiptPage],
) -> Result<ProductionRestoreAuthorityArtifact, ContractError> {
    let authority: ProductionRestoreAuthority =
        serde_json::from_slice(body).map_err(|error| ContractError::Decoding(error.to_string()))?;
    for digest in [
        authority.contract_digest.as_str(),
        authority.publish_result_digest.as_str(),
        authority.content_receipt_manifest_root.as_str(),
        authority.replica_index_receipt_manifest_root.as_str(),
        authority.replica_index_root_sha256.as_str(),
    ] {
        validate_sha256("restore authority digest", digest)?;
    }
    if authority.schema != PRODUCTION_RESTORE_AUTHORITY_SCHEMA
        || authority.replica_content_authority.is_some()
    {
        return invalid("incremental restore authority requires its content authority bytes");
    }
    let compiled = compile_production_restore_authority(
        plan,
        result,
        &authority.backup_replica_plan_id,
        &authority.publish_task_id,
        authority.publish_attempt,
        content_pages,
        index_pages,
    )?;
    if compiled.body != body {
        return invalid("production restore authority is not exact canonical evidence");
    }
    Ok(compiled)
}

/// Strictly decodes canonical incremental restore authority and data mapping.
///
/// # Errors
///
/// Returns an error for malformed, non-canonical, incomplete, or mismatched
/// authority bytes, receipt pages, or flattened remote data.
pub fn decode_incremental_production_restore_authority(
    plan: &ReplicaContentPlanArtifact,
    result: &ReplicaPublishResultArtifact,
    body: &[u8],
    content_pages: &[crate::ContentReceiptPage],
    index_pages: &[ReplicaIndexReceiptPage],
    replica_content_body: &[u8],
) -> Result<
    (
        ProductionRestoreAuthorityArtifact,
        ReplicaContentAuthorityArtifact,
    ),
    ContractError,
> {
    let authority: ProductionRestoreAuthority =
        serde_json::from_slice(body).map_err(|error| ContractError::Decoding(error.to_string()))?;
    let binding = authority
        .replica_content_authority
        .as_ref()
        .ok_or_else(|| {
            ContractError::Invalid("incremental restore content binding is absent".to_owned())
        })?;
    if authority.schema != INCREMENTAL_PRODUCTION_RESTORE_AUTHORITY_SCHEMA
        || plan.plan.predecessor.is_none()
        || binding.bytes
            != u64::try_from(replica_content_body.len()).map_err(|error| {
                ContractError::Invalid(format!("restore content authority bytes: {error}"))
            })?
        || binding.sha256 != body_sha256(replica_content_body)
    {
        return invalid("incremental restore content binding drifted");
    }
    for digest in [
        authority.contract_digest.as_str(),
        authority.publish_result_digest.as_str(),
        authority.content_receipt_manifest_root.as_str(),
        authority.replica_index_receipt_manifest_root.as_str(),
        authority.replica_index_root_sha256.as_str(),
        binding.sha256.as_str(),
        binding.remote_identity_root.as_str(),
    ] {
        validate_sha256("incremental restore authority digest", digest)?;
    }
    let replica_binding = AcceptedPredecessorReplica {
        schema: crate::ACCEPTED_PREDECESSOR_REPLICA_SCHEMA.to_owned(),
        backup_replica_plan_id: authority.backup_replica_plan_id.clone(),
        backup_set_id: plan.plan.backup_set.backup_set_id.clone(),
        contract_digest: plan.sha256.clone(),
        publish_result_digest: result.sha256.clone(),
        logical_root_sha256: plan.plan.backup_set.logical_index_root_sha256.clone(),
        replica_root_sha256: result.result.replica_index_root_sha256.clone(),
        destination_generation: plan.plan.destination.destination_generation.clone(),
        remote_identity_root: binding.remote_identity_root.clone(),
        member_count: plan.plan.backup_set.member_count,
        total_logical_bytes: plan.plan.backup_set.total_logical_bytes,
        content_object_count: binding.content_object_count,
        total_stored_bytes: binding.total_stored_bytes,
    };
    let replica_content = decode_replica_content_authority(&replica_binding, replica_content_body)?;
    let compiled = compile_incremental_production_restore_authority(
        plan,
        result,
        &authority.backup_replica_plan_id,
        &authority.publish_task_id,
        authority.publish_attempt,
        content_pages,
        index_pages,
        &replica_content,
    )?;
    if compiled.body != body {
        return invalid("incremental production restore authority is not exact canonical evidence");
    }
    Ok((compiled, replica_content))
}
