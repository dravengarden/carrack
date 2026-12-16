//! Rust Worker HTTP admission and route parsing.

use serde::Serialize;
use worker::{Env, Headers, Request, Response, Result};

use crate::preset::valid_identifier;

const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

/// Parsed First-Class `DatasetPolicyPreset` operator API route.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum DatasetPolicyPresetRoute {
    /// Publish the next immutable revision for `preset_id`.
    PublishRevision {
        /// Stable preset identifier.
        preset_id: String,
    },
    /// Read one immutable published revision.
    GetRevision {
        /// Stable preset identifier.
        preset_id: String,
        /// Exact positive revision.
        revision: u64,
    },
}

/// Parsed First-Class `TopologySpec` operator API route.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum TopologySpecRoute {
    /// Publish the next immutable revision for `spec_id`.
    PublishRevision {
        /// Stable topology specification identifier.
        spec_id: String,
    },
    /// Read one immutable published topology revision.
    GetRevision {
        /// Stable topology specification identifier.
        spec_id: String,
        /// Exact positive revision.
        revision: u64,
    },
}

/// Parsed First-Class `Dataset` policy operator API route.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum DatasetPolicyRoute {
    /// Read-only dry-run compile preview returning principals and destination digest.
    Preview {
        /// Stable dataset identifier.
        dataset_id: String,
    },
    /// Compile, classify, and atomically activate the next policy sequence.
    Activate {
        /// Stable dataset identifier.
        dataset_id: String,
    },
    /// Update commit-confirmed in-envelope tunable scalars without minting a new activation.
    UpdateTunables {
        /// Stable dataset identifier.
        dataset_id: String,
    },
    /// Read the active compiled policy, epochs, and canonical `retention_owner`.
    GetActive {
        /// Stable dataset identifier.
        dataset_id: String,
    },
    /// Read bounded monotonic activation history.
    ListActivations {
        /// Stable dataset identifier.
        dataset_id: String,
    },
}

/// Result of authenticating an out-of-band dataset policy approval request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ApprovalAuthStatus {
    /// Request presented the distinct `DATASET_POLICY_APPROVAL_TOKEN` bearer.
    Authorized,
    /// Request failed bearer validation (including when `CONTROL_API_TOKEN` was presented).
    Unauthorized,
    /// Approval authority secret is unconfigured or misconfigured to match `CONTROL_API_TOKEN`.
    Unavailable(&'static str),
}

/// Parsed automation-preset API route.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum PresetRoute {
    /// Publish the next revision.
    Revisions {
        /// Stable preset identifier.
        preset_id: String,
    },
    /// Read or activate one immutable revision.
    Revision {
        /// Stable preset identifier.
        preset_id: String,
        /// Exact positive revision.
        revision: u64,
        /// Whether this is the activation action path.
        activate: bool,
    },
}

/// Signed executor task action.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ExecutorTaskAction {
    /// Acquire a new task attempt.
    Lease,
    /// Extend an existing unexpired attempt.
    Renew,
    /// Submit one terminal attempt report.
    Result,
    /// Mint destination credentials for one exact active lease.
    Credentials,
    /// Refresh read credentials for one exact active Hawk materialization claim.
    MaterializationCredentials,
    /// Submit one exact Hawk materialization receipt.
    Materialization,
    /// Stage one bounded page of production content receipts.
    BackupContentReceiptPage,
    /// Stage one bounded portable replica manifest-list page.
    BackupReplicaIndexPage,
    /// Stage one bounded page of verified replica-index object receipts.
    BackupReplicaIndexReceiptPage,
    /// Stage the constant-size shell of the uploaded replica root.
    BackupReplicaRoot,
    /// Stage one bounded page of content-addressed VFS projection artifacts.
    BackupVfsEvidencePage,
}

/// Signed durable command-log action for one executor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum ExecutorCommandRoute {
    /// Fetch the next bounded ordered command page.
    List(String),
    /// Durably acknowledge one exact command.
    Accept {
        /// Executor that owns the command sequence.
        executor_id: String,
        /// Stable command identity.
        command_id: String,
    },
    /// Mark one accepted command as actively executing.
    Running {
        /// Executor that owns the command sequence.
        executor_id: String,
        /// Stable command identity.
        command_id: String,
    },
    /// Submit one terminal typed command result.
    Result {
        /// Executor that owns the command sequence.
        executor_id: String,
        /// Stable command identity.
        command_id: String,
    },
}

/// Parse one exact executor WebSocket connection path.
pub(crate) fn parse_executor_connect_path(path: &str) -> Option<&str> {
    let executor_id = path
        .strip_prefix("/api/v1/agents/")?
        .strip_suffix("/connect")?;
    valid_executor_id(executor_id).then_some(executor_id)
}

/// Parse only exact executor command-log paths.
#[must_use]
pub(crate) fn parse_executor_command_path(path: &str) -> Option<ExecutorCommandRoute> {
    let rest = path.strip_prefix("/api/v1/agents/")?;
    let (executor_id, suffix) = rest.split_once("/commands")?;
    if !valid_identifier(executor_id) {
        return None;
    }
    if suffix.is_empty() {
        return Some(ExecutorCommandRoute::List(executor_id.to_owned()));
    }
    let action = suffix.strip_prefix('/')?;
    let (command_id, action_kind) = if let Some(id) = action.strip_suffix(":accept") {
        (id, "accept")
    } else if let Some(id) = action.strip_suffix(":running") {
        (id, "running")
    } else {
        (action.strip_suffix(":result")?, "result")
    };
    valid_command_id(command_id).then(|| match action_kind {
        "accept" => ExecutorCommandRoute::Accept {
            executor_id: executor_id.to_owned(),
            command_id: command_id.to_owned(),
        },
        "running" => ExecutorCommandRoute::Running {
            executor_id: executor_id.to_owned(),
            command_id: command_id.to_owned(),
        },
        _ => ExecutorCommandRoute::Result {
            executor_id: executor_id.to_owned(),
            command_id: command_id.to_owned(),
        },
    })
}

fn valid_command_id(value: &str) -> bool {
    value.strip_prefix("cmd_").is_some_and(|digest| {
        digest.len() == 40
            && digest
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    })
}

/// Operator action on one enrollment resource.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum EnrollmentOperatorAction {
    /// Read public enrollment state.
    Get,
    /// Revoke one still-unused grant.
    Revoke,
}

/// Read-only executor inventory route.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum InventoryRoute {
    /// List durable executor fleet state and tombstones.
    Executors,
    /// List generation-bound identity evidence.
    Identities,
    /// List current bounded executor health evidence.
    Health,
    /// List provider registry entries.
    Providers,
    /// Read one provider registry entry.
    Provider(String),
    /// List desired-state pools.
    Pools,
    /// Read one pool and its membership evidence.
    Pool(String),
}

/// Metadata-only telemetry query route.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TelemetryRoute {
    /// Regional staging pools.
    Pools,
    /// Accepted Hawk import watermarks.
    Watermarks,
    /// Paged delivery receipts.
    Receipts,
}

/// Catalog synchronization action for one durable consumer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CatalogConsumerAction {
    /// Read a deterministic recovery plan.
    SyncPlan,
    /// Accept an exactly verified committed version.
    Accept,
}

/// Read-only alert and policy route.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AlertQueryRoute {
    /// Bounded alert list.
    Alerts,
    /// Bounded alert-related audit activity.
    Activity,
    /// Lifecycle monitor policy.
    LifecyclePolicy,
    /// Executor-health monitor policy.
    HealthPolicy,
}

/// Access-authenticated browser mutation route.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum BrowserMutationRoute {
    /// Update the lifecycle monitor policy.
    LifecyclePolicy,
    /// Update the executor-health monitor policy.
    HealthPolicy,
    /// Acknowledge one alert.
    AcknowledgeAlert(String),
}

/// Parse only exact browser mutation paths.
#[must_use]
pub(crate) fn parse_browser_mutation_route(path: &str) -> Option<BrowserMutationRoute> {
    match path {
        "/api/v1/browser/lifecycle-monitor-policy" => Some(BrowserMutationRoute::LifecyclePolicy),
        "/api/v1/browser/executor-health-monitor-policy" => {
            Some(BrowserMutationRoute::HealthPolicy)
        }
        _ => {
            let alert_id = path
                .strip_prefix("/api/v1/browser/alerts/")?
                .strip_suffix(":acknowledge")?;
            ((1..=128).contains(&alert_id.len())
                && alert_id
                    .bytes()
                    .enumerate()
                    .all(|(index, byte)| match byte {
                        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => true,
                        b'.' | b'_' | b'-' => index > 0,
                        _ => false,
                    }))
            .then(|| BrowserMutationRoute::AcknowledgeAlert(alert_id.to_owned()))
        }
    }
}

/// Parse exact read-only alert and monitor-policy routes.
#[must_use]
pub(crate) fn parse_alert_query_route(path: &str) -> Option<AlertQueryRoute> {
    match path {
        "/api/v1/alerts" => Some(AlertQueryRoute::Alerts),
        "/api/v1/alerts/activity" => Some(AlertQueryRoute::Activity),
        "/api/v1/lifecycle-monitor-policy" => Some(AlertQueryRoute::LifecyclePolicy),
        "/api/v1/executor-health-monitor-policy" => Some(AlertQueryRoute::HealthPolicy),
        _ => None,
    }
}

/// Parse one exact alert acknowledgement path.
#[must_use]
pub(crate) fn parse_alert_acknowledgement_path(path: &str) -> Option<&str> {
    let alert_id = path
        .strip_prefix("/api/v1/alerts/")?
        .strip_suffix(":acknowledge")?;
    ((1..=512).contains(&alert_id.len())
        && alert_id
            .bytes()
            .enumerate()
            .all(|(index, byte)| match byte {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => true,
                b'.' | b'_' | b'-' => index > 0,
                _ => false,
            }))
    .then_some(alert_id)
}

/// Parse one exact read-only alert resource path.
#[must_use]
pub(crate) fn parse_alert_resource_path(path: &str) -> Option<&str> {
    let alert_id = path.strip_prefix("/api/v1/alerts/")?;
    (alert_id != "activity"
        && (1..=512).contains(&alert_id.len())
        && alert_id
            .bytes()
            .enumerate()
            .all(|(index, byte)| match byte {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => true,
                b'.' | b'_' | b'-' => index > 0,
                _ => false,
            }))
    .then_some(alert_id)
}

/// Parse one exact operator-intent resource path.
#[must_use]
pub(crate) fn parse_operator_intent_path(path: &str) -> Option<&str> {
    let intent_id = path.strip_prefix("/api/v1/operator-intents/")?;
    intent_id
        .strip_prefix("intent_")
        .is_some_and(|digest| {
            digest.len() == 40
                && digest
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        })
        .then_some(intent_id)
}

/// Parse one exact sample-campaign promotion action path.
#[must_use]
pub(crate) fn parse_sample_campaign_promotion_path(path: &str) -> Option<&str> {
    let base = path.strip_suffix(":promote-sample-campaign")?;
    parse_operator_intent_path(base)
}

/// Parse one exact executor-drain application action path.
#[must_use]
pub(crate) fn parse_executor_drain_apply_path(path: &str) -> Option<&str> {
    let base = path.strip_suffix(":apply-executor-drain")?;
    parse_operator_intent_path(base)
}

/// Parse one exact Hawk-registration application action path.
#[must_use]
pub(crate) fn parse_hawk_registration_apply_path(path: &str) -> Option<&str> {
    let base = path.strip_suffix(":apply-hawk-registration")?;
    parse_operator_intent_path(base)
}

/// Parse one exact catalog-bootstrap application action path.
#[must_use]
pub(crate) fn parse_catalog_bootstrap_apply_path(path: &str) -> Option<&str> {
    let base = path.strip_suffix(":apply-catalog-bootstrap")?;
    parse_operator_intent_path(base)
}

/// Parse one exact catalog object-set import application path.
#[must_use]
pub(crate) fn parse_catalog_object_set_import_apply_path(path: &str) -> Option<&str> {
    let base = path.strip_suffix(":apply-catalog-object-set-import")?;
    parse_operator_intent_path(base)
}

/// Parse one exact catalog-policy-update application action path.
#[must_use]
pub(crate) fn parse_catalog_policy_update_apply_path(path: &str) -> Option<&str> {
    let base = path.strip_suffix(":apply-catalog-policy-update")?;
    parse_operator_intent_path(base)
}

/// Parse one exact catalog raw-transfer-policy application path.
#[must_use]
pub(crate) fn parse_catalog_raw_transfer_policy_apply_path(path: &str) -> Option<&str> {
    let base = path.strip_suffix(":apply-catalog-raw-transfer-policy")?;
    parse_operator_intent_path(base)
}

/// Parse one exact release-deployment authority action path.
#[must_use]
pub(crate) fn parse_release_deployment_action_path(path: &str) -> Option<(&str, &str)> {
    for action in ["approve-release", "claim-release", "release-result"] {
        let suffix = format!(":{action}");
        if let Some(base) = path.strip_suffix(&suffix)
            && let Some(intent_id) = parse_operator_intent_path(base)
        {
            return Some((intent_id, action));
        }
    }
    None
}

/// Parse one exact lifecycle-renewal plan resource path.
#[must_use]
pub(crate) fn parse_lifecycle_renewal_path(path: &str) -> Option<&str> {
    let plan_id = path.strip_prefix("/api/v1/executor-lifecycle-renewals/")?;
    plan_id
        .strip_prefix("elr_")
        .is_some_and(|digest| {
            digest.len() == 40
                && digest
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        })
        .then_some(plan_id)
}

/// Parse one exact lifecycle-renewal approval action path.
#[must_use]
pub(crate) fn parse_lifecycle_renewal_approval_path(path: &str) -> Option<&str> {
    let base = path.strip_suffix(":approve")?;
    parse_lifecycle_renewal_path(base)
}

/// Parse one exact lifecycle-renewal claim action path.
#[must_use]
pub(crate) fn parse_lifecycle_renewal_claim_path(path: &str) -> Option<&str> {
    let base = path.strip_suffix(":claim")?;
    parse_lifecycle_renewal_path(base)
}

/// Parse one exact lifecycle-renewal result action path.
#[must_use]
pub(crate) fn parse_lifecycle_renewal_result_path(path: &str) -> Option<&str> {
    let base = path.strip_suffix(":result")?;
    parse_lifecycle_renewal_path(base)
}

/// Parse one exact provider-operation plan resource path.
#[must_use]
pub(crate) fn parse_provider_operation_path(path: &str) -> Option<&str> {
    let plan_id = path.strip_prefix("/api/v1/executor-provider-operation-plans/")?;
    plan_id
        .strip_prefix("epo_")
        .or_else(|| plan_id.strip_prefix("scpo_"))
        .is_some_and(|digest| {
            digest.len() == 40
                && digest
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        })
        .then_some(plan_id)
}

/// Parse one exact provider-operation approval action path.
#[must_use]
pub(crate) fn parse_provider_operation_approval_path(path: &str) -> Option<&str> {
    let base = path.strip_suffix(":approve")?;
    parse_provider_operation_path(base)
}

/// Parse one exact provider-operation claim action path.
#[must_use]
pub(crate) fn parse_provider_operation_claim_path(path: &str) -> Option<&str> {
    let base = path.strip_suffix(":claim")?;
    parse_provider_operation_path(base)
}

/// Parse one exact provider-operation result action path.
#[must_use]
pub(crate) fn parse_provider_operation_result_path(path: &str) -> Option<&str> {
    let base = path.strip_suffix(":result")?;
    parse_provider_operation_path(base)
}

/// Parse one exact disposable sample-task compilation action.
#[must_use]
pub(crate) fn parse_sample_task_compile_path(path: &str) -> Option<&str> {
    let base = path.strip_suffix(":compile-sample-task")?;
    parse_provider_operation_path(base).filter(|plan_id| plan_id.starts_with("scpo_"))
}

/// Parse one exact reconciliation provider-compilation action path.
#[must_use]
pub(crate) fn parse_provider_operation_plan_path(path: &str) -> Option<&str> {
    let reconciliation_id = path
        .strip_prefix("/api/v1/executor-pool-reconciliation-plans/")?
        .strip_suffix(":compile-provider")?;
    reconciliation_id
        .strip_prefix("epr_")
        .is_some_and(|digest| {
            digest.len() == 40
                && digest
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        })
        .then_some(reconciliation_id)
}

/// Parse one exact executor-pool reconciliation plan resource path.
#[must_use]
pub(crate) fn parse_pool_reconciliation_plan_resource_path(path: &str) -> Option<&str> {
    let reconciliation_id = path.strip_prefix("/api/v1/executor-pool-reconciliation-plans/")?;
    reconciliation_id
        .strip_prefix("epr_")
        .is_some_and(|digest| {
            digest.len() == 40
                && digest
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        })
        .then_some(reconciliation_id)
}

/// Parse one executor-pool reconciliation planning action path.
#[must_use]
pub(crate) fn parse_pool_reconciliation_path(path: &str) -> Option<&str> {
    let pool_id = path
        .strip_prefix("/api/v1/executor-pools/")?
        .strip_suffix(":reconcile-plan")?;
    valid_identifier(pool_id).then_some(pool_id)
}

/// Parse one immutable executor-pool plan apply action path.
#[must_use]
pub(crate) fn parse_pool_plan_apply_path(path: &str) -> Option<&str> {
    let plan_id = path
        .strip_prefix("/api/v1/executor-pool-plans/")?
        .strip_suffix(":apply")?;
    plan_id
        .strip_prefix("epp_")
        .is_some_and(|digest| {
            digest.len() == 40
                && digest
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        })
        .then_some(plan_id)
}

/// Parse one immutable artifact resource path.
#[must_use]
pub(crate) fn parse_artifact_path(path: &str) -> Option<&str> {
    let artifact_id = path.strip_prefix("/api/v1/artifacts/")?;
    artifact_id
        .strip_prefix("art_")
        .is_some_and(|digest| {
            digest.len() == 40
                && digest
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        })
        .then_some(artifact_id)
}

/// Parse one explain-only artifact-copy retirement path.
#[must_use]
pub(crate) fn parse_retention_explain_path(path: &str) -> Option<&str> {
    let copy_id = path
        .strip_prefix("/api/v1/retention/artifact-copies/")?
        .strip_suffix(":explain")?;
    copy_id
        .strip_prefix("copy_")
        .is_some_and(|digest| {
            digest.len() == 40
                && digest
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        })
        .then_some(copy_id)
}

/// Parse one operator catalog head query path (`/api/v1/catalogs/{id}`).
#[must_use]
pub(crate) fn parse_catalog_head_path(path: &str) -> Option<&str> {
    let catalog_id = path.strip_prefix("/api/v1/catalogs/")?;
    if catalog_id.contains('/') {
        return None;
    }
    ((3..=128).contains(&catalog_id.len())
        && catalog_id
            .bytes()
            .enumerate()
            .all(|(index, byte)| match byte {
                b'a'..=b'z' => true,
                b'0'..=b'9' | b'.' | b'_' | b':' | b'-' => index > 0,
                _ => false,
            }))
    .then_some(catalog_id)
}

/// Parse one catalog candidate staging action path.
#[must_use]
pub(crate) fn parse_catalog_stage_path(path: &str) -> Option<&str> {
    let catalog_id = path
        .strip_prefix("/api/v1/catalogs/")?
        .strip_suffix("/versions:stage")?;
    ((3..=128).contains(&catalog_id.len())
        && catalog_id
            .bytes()
            .enumerate()
            .all(|(index, byte)| match byte {
                b'a'..=b'z' => true,
                b'0'..=b'9' | b'.' | b'_' | b':' | b'-' => index > 0,
                _ => false,
            }))
    .then_some(catalog_id)
}

/// Parse one audited catalog raw-transfer repair creation path.
#[must_use]
pub(crate) fn parse_catalog_raw_transfer_repair_path(path: &str) -> Option<&str> {
    let catalog_id = path
        .strip_prefix("/api/v1/catalogs/")?
        .strip_suffix("/raw-transfer-repairs")?;
    ((3..=128).contains(&catalog_id.len())
        && catalog_id
            .bytes()
            .enumerate()
            .all(|(index, byte)| match byte {
                b'a'..=b'z' => true,
                b'0'..=b'9' | b'.' | b'_' | b':' | b'-' => index > 0,
                _ => false,
            }))
    .then_some(catalog_id)
}

/// Parse one exact repair-object upload credential action path.
#[must_use]
pub(crate) fn parse_catalog_raw_transfer_repair_upload_path(path: &str) -> Option<&str> {
    let base = path.strip_suffix(":upload-credentials")?;
    parse_catalog_raw_transfer_repair_path(base)
}

/// Parse one catalog candidate commitment action path.
#[must_use]
pub(crate) fn parse_catalog_commit_path(path: &str) -> Option<&str> {
    let catalog_id = path
        .strip_prefix("/api/v1/catalogs/")?
        .strip_suffix("/versions:commit")?;
    ((3..=128).contains(&catalog_id.len())
        && catalog_id
            .bytes()
            .enumerate()
            .all(|(index, byte)| match byte {
                b'a'..=b'z' => true,
                b'0'..=b'9' | b'.' | b'_' | b':' | b'-' => index > 0,
                _ => false,
            }))
    .then_some(catalog_id)
}

/// Parse one catalog-consumer synchronization path.
#[must_use]
pub(crate) fn parse_catalog_consumer_path(
    path: &str,
) -> Option<(String, String, CatalogConsumerAction)> {
    let suffix = path.strip_prefix("/api/v1/catalogs/")?;
    let (catalog_id, remainder) = suffix.split_once("/consumers/")?;
    let (consumer_id, action) = if let Some(value) = remainder.strip_suffix(":sync-plan") {
        (value, CatalogConsumerAction::SyncPlan)
    } else {
        (
            remainder.strip_suffix(":accept")?,
            CatalogConsumerAction::Accept,
        )
    };
    let valid = |value: &str| {
        (3..=128).contains(&value.len())
            && value.bytes().enumerate().all(|(index, byte)| match byte {
                b'a'..=b'z' => true,
                b'0'..=b'9' | b'.' | b'_' | b':' | b'-' => index > 0,
                _ => false,
            })
    };
    (valid(catalog_id) && valid(consumer_id))
        .then(|| (catalog_id.to_owned(), consumer_id.to_owned(), action))
}

/// Parse exact telemetry metadata query routes.
#[must_use]
pub(crate) fn parse_telemetry_route(path: &str) -> Option<TelemetryRoute> {
    match path {
        "/api/v1/telemetry/pools" => Some(TelemetryRoute::Pools),
        "/api/v1/telemetry/watermarks" => Some(TelemetryRoute::Watermarks),
        "/api/v1/telemetry/receipts" => Some(TelemetryRoute::Receipts),
        _ => None,
    }
}

/// Parse exact executor provider and pool inventory routes.
#[must_use]
pub(crate) fn parse_inventory_route(path: &str) -> Option<InventoryRoute> {
    match path {
        "/api/v1/executors" => Some(InventoryRoute::Executors),
        "/api/v1/executor-identities" => Some(InventoryRoute::Identities),
        "/api/v1/executor-health" => Some(InventoryRoute::Health),
        "/api/v1/executor-providers" => Some(InventoryRoute::Providers),
        "/api/v1/executor-pools" => Some(InventoryRoute::Pools),
        _ => {
            if let Some(provider_id) = path.strip_prefix("/api/v1/executor-providers/")
                && valid_executor_id(provider_id)
            {
                return Some(InventoryRoute::Provider(provider_id.to_owned()));
            }
            let pool_id = path.strip_prefix("/api/v1/executor-pools/")?;
            valid_executor_id(pool_id).then(|| InventoryRoute::Pool(pool_id.to_owned()))
        }
    }
}

/// Parse one exact operator executor-generation revocation path.
#[must_use]
pub(crate) fn parse_generation_revoke_path(path: &str) -> Option<(&str, u64)> {
    let remainder = path.strip_prefix("/api/v1/executors/")?;
    let (executor_id, generation_action) = remainder.split_once("/generations/")?;
    let generation = generation_action
        .strip_suffix(":revoke")?
        .parse::<u64>()
        .ok()?;
    (valid_executor_id(executor_id) && generation > 0 && generation <= MAX_D1_SAFE_INTEGER)
        .then_some((executor_id, generation))
}

/// Parse one exact generation-bound provider retirement planning path.
#[must_use]
pub(crate) fn parse_retirement_plan_path(path: &str) -> Option<(&str, u64)> {
    let remainder = path.strip_prefix("/api/v1/executors/")?;
    let (executor_id, generation) = remainder.split_once("/generations/")?;
    let generation = generation.strip_suffix(":plan-retirement")?.parse().ok()?;
    (valid_executor_id(executor_id) && generation > 0 && generation <= MAX_D1_SAFE_INTEGER)
        .then_some((executor_id, generation))
}

/// Parse one retirement plan resource or typed action.
#[must_use]
pub(crate) fn parse_retirement_plan_resource_path(path: &str) -> Option<(&str, Option<&str>)> {
    let value = path.strip_prefix("/api/v1/executor-retirement-plans/")?;
    let (plan_id, action) = if let Some(id) = value.strip_suffix(":approve") {
        (id, Some("approve"))
    } else if let Some(id) = value.strip_suffix(":claim") {
        (id, Some("claim"))
    } else if let Some(id) = value.strip_suffix(":result") {
        (id, Some("result"))
    } else if let Some(id) = value.strip_suffix(":reconcile-inventory") {
        (id, Some("reconcile-inventory"))
    } else if let Some(id) = value.strip_suffix(":observe-inventory") {
        (id, Some("observe-inventory"))
    } else if let Some(id) = value.strip_suffix(":plan-recovery") {
        (id, Some("plan-recovery"))
    } else {
        (value, None)
    };
    plan_id
        .strip_prefix("retire_")
        .is_some_and(|digest| {
            digest.len() == 40
                && digest
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        })
        .then_some((plan_id, action))
}

/// Parse one immutable executor-retirement recovery plan resource.
#[must_use]
pub(crate) fn parse_retirement_recovery_path(path: &str) -> Option<(&str, Option<&str>)> {
    let value = path.strip_prefix("/api/v1/executor-retirement-recovery-plans/")?;
    let (recovery_plan_id, action) = if let Some(id) = value.strip_suffix(":approve") {
        (id, Some("approve"))
    } else if let Some(id) = value.strip_suffix(":claim") {
        (id, Some("claim"))
    } else if let Some(id) = value.strip_suffix(":result") {
        (id, Some("result"))
    } else {
        (value, None)
    };
    recovery_plan_id
        .strip_prefix("retire_recovery_")
        .is_some_and(|digest| {
            digest.len() == 40
                && digest
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        })
        .then_some((recovery_plan_id, action))
}

/// Parse one exact generation-bound retirement-readiness path.
#[must_use]
pub(crate) fn parse_retirement_readiness_path(path: &str) -> Option<(&str, u64)> {
    let remainder = path.strip_prefix("/api/v1/executors/")?;
    let (executor_id, generation) = remainder.split_once("/generations/")?;
    let generation = generation.strip_suffix("/retirement-readiness")?;
    let generation = generation.parse::<u64>().ok()?;
    (valid_executor_id(executor_id) && generation > 0 && generation <= MAX_D1_SAFE_INTEGER)
        .then_some((executor_id, generation))
}

#[derive(Serialize)]
struct ErrorEnvelope<'a> {
    error: ErrorBody<'a>,
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    code: &'a str,
    message: &'a str,
}

/// Build the stable JSON error shape without caching.
///
/// # Errors
///
/// Returns an error if the JSON response or its headers cannot be built.
pub fn error_response(code: &str, message: &str, status: u16) -> Result<Response> {
    let headers = no_store_headers()?;
    Ok(Response::from_json(&ErrorEnvelope {
        error: ErrorBody { code, message },
    })?
    .with_status(status)
    .with_headers(headers))
}

/// Add the no-store response contract shared by control API routes.
///
/// # Errors
///
/// Returns an error if a static response header cannot be constructed.
pub fn no_store_headers() -> Result<Headers> {
    let headers = Headers::new();
    headers.set("cache-control", "no-store")?;
    Ok(headers)
}

/// Compare the operator bearer without an early byte mismatch return.
///
/// # Errors
///
/// Returns an error if request headers or the Worker secret binding cannot be
/// read.
pub(crate) fn constant_time_eq(left: &str, right: &str) -> bool {
    let mut different = left.len() ^ right.len();
    let maximum = left.len().max(right.len());
    for index in 0..maximum {
        different |= usize::from(
            left.as_bytes().get(index).copied().unwrap_or_default()
                ^ right.as_bytes().get(index).copied().unwrap_or_default(),
        );
    }
    different == 0
}

#[cfg(test)]
#[must_use]
pub(crate) fn validate_privileged_secret_no_tuner_collision(
    privileged_secret: &str,
    tuner_secret: Option<&str>,
) -> bool {
    validate_privileged_secret_no_tuner_or_previous_collision(privileged_secret, tuner_secret, None)
}

/// Verifies that a bearer secret is at least 32 bytes and consists solely of
/// visible, header-safe ASCII bytes (`0x21..=0x7e`) with no whitespace, CR/LF,
/// or control characters so it can always be sent verbatim in an HTTP
/// `Authorization: Bearer <token>` header (`R7-H4`, `R8-M8`).
#[must_use]
pub(crate) fn valid_http_bearer_secret(secret: &str) -> bool {
    carrack_cf_data_plane::auth::valid_http_bearer_secret(secret)
}

/// Checks `privileged_secret` against both the active `TUNER_API_TOKEN` and an
/// optional comma-separated `TUNER_API_TOKEN_PREVIOUS_SHA256_HEX` binding.
#[must_use]
pub(crate) fn validate_privileged_secret_no_tuner_or_previous_collision(
    privileged_secret: &str,
    tuner_secret: Option<&str>,
    previous_tuner_fp_env: Option<&str>,
) -> bool {
    if !valid_http_bearer_secret(privileged_secret) {
        return false;
    }
    // R8-H1: Reject BOTH verbatim and whitespace/control-trimmed collisions so a
    // malformed tuner token like `<CONTROL_API_TOKEN>\n` can never authenticate as
    // the operator after trimming.
    if let Some(tuner) = tuner_secret
        && !tuner.is_empty()
        && carrack_cf_data_plane::auth::bearer_secrets_collide_normalized(privileged_secret, tuner)
    {
        return false;
    }
    // R5-H1: Only an absent (`None`) previous-fingerprint binding is optional; a present
    // empty or whitespace-only binding MUST fail closed.
    if let Some(prev_raw) = previous_tuner_fp_env {
        let trimmed_prev = prev_raw.trim();
        if trimmed_prev.is_empty() {
            return false;
        }
        let priv_fp = carrack_cf_data_plane::auth::tuner_token_fingerprint_hex(privileged_secret);
        let mut count = 0_usize;
        for part in trimmed_prev.split(',') {
            let fp = part.trim();
            if !carrack_cf_data_plane::auth::valid_tuner_token_fingerprint(fp) {
                return false;
            }
            if constant_time_eq(&priv_fp, fp) {
                return false;
            }
            count += 1;
            if count > 4 {
                return false;
            }
        }
    }
    true
}

fn read_previous_tuner_fp_env(env: &Env) -> Option<String> {
    env.var("TUNER_API_TOKEN_PREVIOUS_SHA256_HEX")
        .ok()
        .map(|v| v.to_string())
        .or_else(|| {
            env.secret("TUNER_API_TOKEN_PREVIOUS_SHA256_HEX")
                .ok()
                .map(|s| s.to_string())
        })
}

fn tuner_token_collides(privileged_secret: &str, env: &Env) -> bool {
    let tuner = env.secret("TUNER_API_TOKEN").ok().map(|s| s.to_string());
    let prev_fp = read_previous_tuner_fp_env(env);
    !validate_privileged_secret_no_tuner_or_previous_collision(
        privileged_secret,
        tuner.as_deref(),
        prev_fp.as_deref(),
    )
}

/// Validates that `TUNER_API_TOKEN` is distinct from all privileged bindings AND
/// that `CONTROL_API_TOKEN` + optional `TUNER_API_TOKEN_PREVIOUS_SHA256_HEX` are
/// valid so autonomous mutations can never outlive the operator freeze kill switch (R6-H1).
#[must_use]
pub(crate) fn validate_tuner_agent_auth_config(
    tuner_secret: &str,
    operator_secret: Option<&str>,
    previous_tuner_fp_env: Option<&str>,
    other_privileged_secrets: &[&str],
) -> bool {
    let Some(op) = operator_secret else {
        return false;
    };
    if !validate_privileged_secret_no_tuner_or_previous_collision(
        op,
        Some(tuner_secret),
        previous_tuner_fp_env,
    ) {
        return false;
    }
    let mut all_privileged = Vec::with_capacity(1 + other_privileged_secrets.len());
    all_privileged.push(op);
    all_privileged.extend_from_slice(other_privileged_secrets);
    crate::ai_tuning_routes::validate_distinct_tuner_secret(tuner_secret, &all_privileged)
}

pub(crate) fn authorized(request: &Request, env: &Env) -> Result<bool> {
    let Some(value) = request.headers().get("authorization")? else {
        return Ok(false);
    };
    let Some(supplied) = value.strip_prefix("Bearer ") else {
        return Ok(false);
    };
    let expected = env.secret("CONTROL_API_TOKEN")?.to_string();
    if tuner_token_collides(&expected, env) {
        return Ok(false);
    }
    Ok(constant_time_eq(supplied, &expected))
}

/// Authenticates the scoped refresh-interlock service identity
/// (`CONTROL_REFRESH_INTERLOCK_TOKEN`) used exclusively by `SinkAccountDO`
/// to coordinate `/api/v1/v2-cf-data-plane/refresh-interlocks*` without ever
/// granting operator `CONTROL_API_TOKEN` privileges (attempts, publication,
/// keyring cutover, grants, or GC).
///
/// Fails closed if the secret is missing, shorter than 32 bytes, or identical
/// to `CONTROL_API_TOKEN`.
///
/// # Errors
///
/// Returns an error if request headers cannot be read.
pub(crate) fn authorized_refresh_interlock_service(request: &Request, env: &Env) -> Result<bool> {
    let Some(value) = request.headers().get("authorization")? else {
        return Ok(false);
    };
    let Some(supplied) = value.strip_prefix("Bearer ") else {
        return Ok(false);
    };
    let Ok(expected_secret) = env.secret("CONTROL_REFRESH_INTERLOCK_TOKEN") else {
        return Ok(false);
    };
    let expected = expected_secret.to_string();
    if expected.len() < 32 {
        return Ok(false);
    }
    if tuner_token_collides(&expected, env) {
        return Ok(false);
    }
    if let Ok(op_secret) = env.secret("CONTROL_API_TOKEN")
        && carrack_cf_data_plane::auth::bearer_secrets_collide_normalized(
            &expected,
            &op_secret.to_string(),
        )
    {
        return Ok(false);
    }
    Ok(constant_time_eq(supplied, &expected))
}

/// Authenticates the scoped Tier-1 AI tuning bearer (`TUNER_API_TOKEN`)
/// for scoped Tier-1 and shadow operations. Freeze and unfreeze always
/// require the operator bearer.
///
/// Fails closed if missing, shorter than 32 bytes, or identical to
/// `CONTROL_API_TOKEN`, `CONTROL_REFRESH_INTERLOCK_TOKEN`, or
/// `DATASET_POLICY_APPROVAL_TOKEN`.
///
/// # Errors
///
/// Returns an error if request headers cannot be read.
pub(crate) fn authorized_tuner_agent(request: &Request, env: &Env) -> Result<bool> {
    let Some(value) = request.headers().get("authorization")? else {
        return Ok(false);
    };
    let Some(supplied) = value.strip_prefix("Bearer ") else {
        return Ok(false);
    };
    let Ok(expected_secret) = env.secret("TUNER_API_TOKEN") else {
        return Ok(false);
    };
    let expected = expected_secret.to_string();
    let op = env.secret("CONTROL_API_TOKEN").ok().map(|s| s.to_string());
    let prev_fp = read_previous_tuner_fp_env(env);
    let interlock = env
        .secret("CONTROL_REFRESH_INTERLOCK_TOKEN")
        .ok()
        .map(|s| s.to_string())
        .unwrap_or_default();
    let approval = env
        .secret("DATASET_POLICY_APPROVAL_TOKEN")
        .ok()
        .map(|s| s.to_string())
        .unwrap_or_default();
    let crypto_api = env
        .secret("CRYPTO_WORKER_API_TOKEN")
        .ok()
        .map(|s| s.to_string())
        .unwrap_or_default();
    let crypto_admin = env
        .secret("CRYPTO_WORKER_ADMIN_TOKEN")
        .ok()
        .map(|s| s.to_string())
        .unwrap_or_default();
    let mover_api = env
        .secret("BYTE_MOVER_API_TOKEN")
        .ok()
        .map(|s| s.to_string())
        .unwrap_or_default();
    let mover_admin = env
        .secret("BYTE_MOVER_ADMIN_TOKEN")
        .ok()
        .map(|s| s.to_string())
        .unwrap_or_default();
    if !validate_tuner_agent_auth_config(
        &expected,
        op.as_deref(),
        prev_fp.as_deref(),
        &[
            interlock.as_str(),
            approval.as_str(),
            crypto_api.as_str(),
            crypto_admin.as_str(),
            mover_api.as_str(),
            mover_admin.as_str(),
        ],
    ) {
        return Ok(false);
    }
    Ok(constant_time_eq(supplied, &expected))
}

/// Authenticate one out-of-band dataset policy approval request against the
/// dedicated `DATASET_POLICY_APPROVAL_TOKEN` secret, failing closed if the
/// secret is missing, too short, or equal to `CONTROL_API_TOKEN`.
///
/// # Errors
///
/// Returns an error if request headers cannot be read.
pub(crate) fn verify_dataset_policy_approval_authority(
    request: &Request,
    env: &Env,
) -> Result<ApprovalAuthStatus> {
    let Ok(expected_secret) = env.secret("DATASET_POLICY_APPROVAL_TOKEN") else {
        return Ok(ApprovalAuthStatus::Unavailable(
            "DATASET_POLICY_APPROVAL_TOKEN is not configured",
        ));
    };
    let expected = expected_secret.to_string();
    if expected.len() < 32 {
        return Ok(ApprovalAuthStatus::Unavailable(
            "DATASET_POLICY_APPROVAL_TOKEN must be at least 32 characters",
        ));
    }
    if let Ok(control_secret) = env.secret("CONTROL_API_TOKEN")
        && carrack_cf_data_plane::auth::bearer_secrets_collide_normalized(
            &expected,
            &control_secret.to_string(),
        )
    {
        return Ok(ApprovalAuthStatus::Unavailable(
            "DATASET_POLICY_APPROVAL_TOKEN must be distinct from CONTROL_API_TOKEN",
        ));
    }
    if tuner_token_collides(&expected, env) {
        return Ok(ApprovalAuthStatus::Unavailable(
            "DATASET_POLICY_APPROVAL_TOKEN must be distinct from TUNER_API_TOKEN",
        ));
    }
    let Some(value) = request.headers().get("authorization")? else {
        return Ok(ApprovalAuthStatus::Unauthorized);
    };
    let Some(supplied) = value.strip_prefix("Bearer ") else {
        return Ok(ApprovalAuthStatus::Unauthorized);
    };
    if constant_time_eq(supplied, &expected) {
        Ok(ApprovalAuthStatus::Authorized)
    } else {
        Ok(ApprovalAuthStatus::Unauthorized)
    }
}

fn valid_dataset_policy_identifier(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value != "."
        && value != ".."
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

/// Parse only the exact First-Class `DatasetPolicyPreset` operator routes.
#[must_use]
pub(crate) fn parse_dataset_policy_preset_route(path: &str) -> Option<DatasetPolicyPresetRoute> {
    let remainder = path.strip_prefix("/api/v1/dataset-policy-presets/")?;
    let segments = remainder.split('/').collect::<Vec<_>>();
    match segments.as_slice() {
        [preset_id, "revisions"] if valid_dataset_policy_identifier(preset_id) => {
            Some(DatasetPolicyPresetRoute::PublishRevision {
                preset_id: (*preset_id).to_owned(),
            })
        }
        [preset_id, "revisions", revision_text] if valid_dataset_policy_identifier(preset_id) => {
            let revision = revision_text.parse::<u64>().ok()?;
            (revision > 0 && revision <= MAX_D1_SAFE_INTEGER).then(|| {
                DatasetPolicyPresetRoute::GetRevision {
                    preset_id: (*preset_id).to_owned(),
                    revision,
                }
            })
        }
        _ => None,
    }
}

/// Parse only the exact First-Class `TopologySpec` operator routes.
#[must_use]
pub(crate) fn parse_topology_spec_route(path: &str) -> Option<TopologySpecRoute> {
    let remainder = path.strip_prefix("/api/v1/topology-specs/")?;
    let segments = remainder.split('/').collect::<Vec<_>>();
    match segments.as_slice() {
        [spec_id, "revisions"] if valid_dataset_policy_identifier(spec_id) => {
            Some(TopologySpecRoute::PublishRevision {
                spec_id: (*spec_id).to_owned(),
            })
        }
        [spec_id, "revisions", revision_text] if valid_dataset_policy_identifier(spec_id) => {
            let revision = revision_text.parse::<u64>().ok()?;
            (revision > 0 && revision <= MAX_D1_SAFE_INTEGER).then(|| {
                TopologySpecRoute::GetRevision {
                    spec_id: (*spec_id).to_owned(),
                    revision,
                }
            })
        }
        _ => None,
    }
}

/// Parse only the exact executor-signed V2 archive sink observation route.
#[must_use]
pub(crate) fn parse_v2_archive_sink_observe_path(path: &str) -> Option<(&str, &str)> {
    let remainder = path.strip_prefix("/api/v1/executors/")?;
    let segments = remainder.split('/').collect::<Vec<_>>();
    let [executor_id, "v2-archive-sinks", sink_action] = segments.as_slice() else {
        return None;
    };
    let sink_id = sink_action.strip_suffix(":observe")?;
    (valid_executor_id(executor_id) && valid_dataset_policy_identifier(sink_id))
        .then_some((*executor_id, sink_id))
}

/// Parse only the exact executor-signed V2 orthogonal `credential_health` observation route.
#[must_use]
pub(crate) fn parse_v2_credential_health_observe_path(path: &str) -> Option<(&str, &str)> {
    let remainder = path.strip_prefix("/api/v1/executors/")?;
    let segments = remainder.split('/').collect::<Vec<_>>();
    let [executor_id, "credential-health", grant_action] = segments.as_slice() else {
        return None;
    };
    let grant_id = grant_action.strip_suffix(":observe")?;
    let valid_grant = (1..=128).contains(&grant_id.len())
        && grant_id != "."
        && grant_id != ".."
        && grant_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'));
    (valid_executor_id(executor_id) && valid_grant).then_some((*executor_id, grant_id))
}

/// Parse only the exact operator V2 extended hold release route.
#[must_use]
pub(crate) fn parse_v2_hold_release_path(path: &str) -> Option<&str> {
    let remainder = path.strip_prefix("/api/v1/v2-holds/")?;
    if remainder.contains('/') {
        return None;
    }
    let hold_id = remainder.strip_suffix(":release")?;
    let valid_hold = (1..=128).contains(&hold_id.len())
        && hold_id != "."
        && hold_id != ".."
        && hold_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'));
    valid_hold.then_some(hold_id)
}

/// Parse only the exact operator V2 archive sink activation/status route.
#[must_use]
pub(crate) fn parse_v2_archive_sink_activate_path(path: &str) -> Option<&str> {
    let remainder = path.strip_prefix("/api/v1/v2-archive-sinks/")?;
    if remainder.contains('/') {
        return None;
    }
    let sink_id = remainder.strip_suffix(":activate")?;
    valid_dataset_policy_identifier(sink_id).then_some(sink_id)
}

/// Parse only the exact operator V2 archive sink circuit-state update route.
#[must_use]
pub(crate) fn parse_v2_archive_sink_circuit_state_path(path: &str) -> Option<&str> {
    let remainder = path.strip_prefix("/api/v1/v2-archive-sinks/")?;
    if remainder.contains('/') {
        return None;
    }
    let sink_id = remainder.strip_suffix(":circuit-state")?;
    valid_dataset_policy_identifier(sink_id).then_some(sink_id)
}

/// Parse only the exact operator V2 task `:block` route.
#[must_use]
pub(crate) fn parse_task_block_path(path: &str) -> Option<&str> {
    let remainder = path.strip_prefix("/api/v1/tasks/")?;
    let task_id = remainder.strip_suffix(":block")?;
    valid_task_id(task_id).then_some(task_id)
}

/// Parse only the exact operator V2 task `:unblock` route.
#[must_use]
pub(crate) fn parse_task_unblock_path(path: &str) -> Option<&str> {
    let remainder = path.strip_prefix("/api/v1/tasks/")?;
    let task_id = remainder.strip_suffix(":unblock")?;
    valid_task_id(task_id).then_some(task_id)
}

/// Parse only the exact operator V2 task fenced-evidence audit query route.
#[must_use]
pub(crate) fn parse_task_fenced_evidence_path(path: &str) -> Option<&str> {
    let remainder = path.strip_prefix("/api/v1/tasks/")?;
    let task_id = remainder.strip_suffix("/fenced-evidence")?;
    valid_task_id(task_id).then_some(task_id)
}

/// Parse only the exact operator per-archive D1 browse VFS sunset route.
///
/// Accepts slug and colon-bearing legacy archive IDs (`1..=192` chars without `/`).
/// Archive IDs containing `/` or broader legacy characters use `/api/v1/archives:vfs-sunset`.
#[must_use]
pub(crate) fn parse_archive_vfs_sunset_path(path: &str) -> Option<&str> {
    let remainder = path.strip_prefix("/api/v1/archives/")?;
    let archive_id = remainder.strip_suffix("/vfs-sunset")?;
    if !(1..=192).contains(&archive_id.len())
        || archive_id == "."
        || archive_id == ".."
        || archive_id.contains('/')
        || !archive_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return None;
    }
    Some(archive_id)
}

/// Parse only the exact signed executor Clio L1 safety-rollup ingest route.
#[must_use]
pub(crate) fn parse_executor_l1_rollups_path(path: &str) -> Option<&str> {
    let executor_id = path
        .strip_prefix("/api/v1/executors/")?
        .strip_suffix("/l1-rollups")?;
    valid_executor_id(executor_id).then_some(executor_id)
}

/// Parse only the exact out-of-band dataset policy approval route.
#[must_use]
pub(crate) fn parse_dataset_policy_approval_path(path: &str) -> Option<&str> {
    let remainder = path.strip_prefix("/api/v1/datasets/")?;
    let segments = remainder.split('/').collect::<Vec<_>>();
    match segments.as_slice() {
        [dataset_id, "policy:approve"] if valid_dataset_policy_identifier(dataset_id) => {
            Some(*dataset_id)
        }
        _ => None,
    }
}

/// Parse only the exact out-of-band audited legacy identity adoption route.
#[must_use]
pub(crate) fn parse_dataset_legacy_identity_adopt_path(path: &str) -> Option<&str> {
    let remainder = path.strip_prefix("/api/v1/datasets/")?;
    let segments = remainder.split('/').collect::<Vec<_>>();
    match segments.as_slice() {
        [dataset_id, "legacy-identity:adopt"] if valid_dataset_policy_identifier(dataset_id) => {
            Some(*dataset_id)
        }
        _ => None,
    }
}

/// Match only the exact out-of-band approval route authorizing bounded malformed legacy
/// keyring issuer recovery (`R13-H3`, authenticated strictly via `DATASET_POLICY_APPROVAL_TOKEN`).
#[must_use]
pub(crate) fn is_keyring_malformed_issuer_recovery_approval_path(path: &str) -> bool {
    path == "/api/v1/v2-cf-data-plane/keyring-cutover/malformed-issuer-recovery:approve"
}

/// Parse only the exact First-Class `Dataset` policy operator routes.
#[must_use]
pub(crate) fn parse_dataset_policy_route(path: &str) -> Option<DatasetPolicyRoute> {
    let remainder = path.strip_prefix("/api/v1/datasets/")?;
    let segments = remainder.split('/').collect::<Vec<_>>();
    match segments.as_slice() {
        [dataset_id, "policy:preview"] if valid_dataset_policy_identifier(dataset_id) => {
            Some(DatasetPolicyRoute::Preview {
                dataset_id: (*dataset_id).to_owned(),
            })
        }
        [dataset_id, "policy:activate"] if valid_dataset_policy_identifier(dataset_id) => {
            Some(DatasetPolicyRoute::Activate {
                dataset_id: (*dataset_id).to_owned(),
            })
        }
        [dataset_id, "policy", "tunables"] if valid_dataset_policy_identifier(dataset_id) => {
            Some(DatasetPolicyRoute::UpdateTunables {
                dataset_id: (*dataset_id).to_owned(),
            })
        }
        [dataset_id, "policy", "active"] if valid_dataset_policy_identifier(dataset_id) => {
            Some(DatasetPolicyRoute::GetActive {
                dataset_id: (*dataset_id).to_owned(),
            })
        }
        [dataset_id, "policy", "activations"] if valid_dataset_policy_identifier(dataset_id) => {
            Some(DatasetPolicyRoute::ListActivations {
                dataset_id: (*dataset_id).to_owned(),
            })
        }
        _ => None,
    }
}

/// Parse only the exact preset API path shapes.
#[must_use]
pub(crate) fn parse_preset_route(path: &str) -> Option<PresetRoute> {
    let remainder = path.strip_prefix("/api/v1/automation-presets/")?;
    let segments = remainder.split('/').collect::<Vec<_>>();
    match segments.as_slice() {
        [preset_id, "revisions"] if valid_identifier(preset_id) => Some(PresetRoute::Revisions {
            preset_id: (*preset_id).to_owned(),
        }),
        [preset_id, "revisions", revision_action] if valid_identifier(preset_id) => {
            let (revision_text, activate) = revision_action
                .strip_suffix(":activate")
                .map_or((*revision_action, false), |revision| (revision, true));
            let revision = revision_text.parse::<u64>().ok()?;
            (revision > 0 && revision <= MAX_D1_SAFE_INTEGER).then(|| PresetRoute::Revision {
                preset_id: (*preset_id).to_owned(),
                revision,
                activate,
            })
        }
        _ => None,
    }
}

/// Parse one exact immutable task-resource path.
#[must_use]
pub(crate) fn parse_task_path(path: &str) -> Option<&str> {
    let task_id = path.strip_prefix("/api/v1/tasks/")?;
    valid_task_id(task_id).then_some(task_id)
}

/// Parse one exact delta-to-relay-task compilation action.
#[must_use]
pub(crate) fn parse_relay_task_compile_path(path: &str) -> Option<&str> {
    let delta_set_id = path
        .strip_prefix("/api/v1/delta-sets/")?
        .strip_suffix(":compile-relay-task")?;
    ((3..=128).contains(&delta_set_id.len())
        && delta_set_id
            .bytes()
            .enumerate()
            .all(|(index, byte)| match byte {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => true,
                b'.' | b'_' | b'-' => index > 0,
                _ => false,
            }))
    .then_some(delta_set_id)
}

/// Parse one exact signed executor task path.
#[must_use]
pub(crate) fn parse_executor_task_path(path: &str) -> Option<(&str, &str, ExecutorTaskAction)> {
    let remainder = path.strip_prefix("/api/v1/executors/")?;
    let (executor_id, task_action) = remainder.split_once("/tasks/")?;
    if !valid_executor_id(executor_id) {
        return None;
    }
    let (task_id, action) = task_action.rsplit_once(':')?;
    if !valid_task_id(task_id) {
        return None;
    }
    let action = match action {
        "lease" => ExecutorTaskAction::Lease,
        "renew" => ExecutorTaskAction::Renew,
        "result" => ExecutorTaskAction::Result,
        "credentials" => ExecutorTaskAction::Credentials,
        "materialization-credentials" => ExecutorTaskAction::MaterializationCredentials,
        "materialization" => ExecutorTaskAction::Materialization,
        "backup-content-receipt-page" => ExecutorTaskAction::BackupContentReceiptPage,
        "backup-replica-index-page" => ExecutorTaskAction::BackupReplicaIndexPage,
        "backup-replica-index-receipt-page" => ExecutorTaskAction::BackupReplicaIndexReceiptPage,
        "backup-replica-root" => ExecutorTaskAction::BackupReplicaRoot,
        "backup-vfs-evidence-page" => ExecutorTaskAction::BackupVfsEvidencePage,
        _ => return None,
    };
    Some((executor_id, task_id, action))
}

/// Parse one exact signed executor next-task claim path.
#[must_use]
pub(crate) fn parse_executor_task_claim_path(path: &str) -> Option<&str> {
    let executor_id = path
        .strip_prefix("/api/v1/executors/")?
        .strip_suffix("/tasks:claim")?;
    valid_executor_id(executor_id).then_some(executor_id)
}

/// Parse one exact signed Hawk materialization-claim path.
#[must_use]
pub(crate) fn parse_materialization_claim_path(path: &str) -> Option<&str> {
    let executor_id = path
        .strip_prefix("/api/v1/executors/")?
        .strip_suffix("/materializations:claim")?;
    valid_executor_id(executor_id).then_some(executor_id)
}

/// Parse one exact signed Hawk backup-source authority report path.
#[must_use]
pub(crate) fn parse_backup_source_authority_path(path: &str) -> Option<&str> {
    let executor_id = path
        .strip_prefix("/api/v1/executors/")?
        .strip_suffix("/backup-source-authorities:report")?;
    valid_executor_id(executor_id).then_some(executor_id)
}

/// Parse one exact signed Hawk backup-destination observation path.
#[must_use]
pub(crate) fn parse_backup_destination_observation_path(path: &str) -> Option<&str> {
    let executor_id = path
        .strip_prefix("/api/v1/executors/")?
        .strip_suffix("/backup-destinations:observe")?;
    valid_executor_id(executor_id).then_some(executor_id)
}

/// Parse one exact operator credential-health resource path.
#[must_use]
pub(crate) fn parse_backup_destination_credential_path(path: &str) -> Option<&str> {
    let destination_id = path
        .strip_prefix("/api/v1/backup-destinations/")?
        .strip_suffix(":credential-health")?;
    valid_executor_id(destination_id).then_some(destination_id)
}

/// Parse one exact signed executor state path.
#[must_use]
pub(crate) fn parse_executor_state_path(path: &str) -> Option<&str> {
    let executor_id = path
        .strip_prefix("/api/v1/executors/")?
        .strip_suffix("/state")?;
    valid_executor_id(executor_id).then_some(executor_id)
}

/// Parse one exact one-shot enrollment connect path.
#[must_use]
pub(crate) fn parse_enrollment_connect_path(path: &str) -> Option<&str> {
    let enrollment_id = path
        .strip_prefix("/api/v1/executor-enrollments/")?
        .strip_suffix("/connect")?;
    enrollment_id
        .strip_prefix("enroll_")
        .is_some_and(|digest| {
            digest.len() == 40
                && digest
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        })
        .then_some(enrollment_id)
}

/// Parse one exact operator enrollment resource path.
#[must_use]
pub(crate) fn parse_enrollment_operator_path(
    path: &str,
) -> Option<(&str, EnrollmentOperatorAction)> {
    let resource = path.strip_prefix("/api/v1/executor-enrollments/")?;
    let (enrollment_id, action) = resource
        .strip_suffix(":revoke")
        .map_or((resource, EnrollmentOperatorAction::Get), |value| {
            (value, EnrollmentOperatorAction::Revoke)
        });
    let valid = enrollment_id.strip_prefix("enroll_").is_some_and(|digest| {
        digest.len() == 40
            && digest
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    });
    valid.then_some((enrollment_id, action))
}

pub(crate) fn valid_executor_id(value: &str) -> bool {
    (3..=128).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'a'..=b'z' | b'0'..=b'9' => true,
            b'.' | b'_' | b':' | b'-' => index > 0,
            _ => false,
        })
}

pub(crate) fn valid_task_id(value: &str) -> bool {
    value.strip_prefix("task_").is_some_and(|digest| {
        digest.len() == 40
            && digest
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    })
}

/// Executor-signed V2 Cloudflare backup staging attempt routes (`R1`, `R2`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum ExecutorCfStagingRoute<'a> {
    /// `POST /api/v1/executors/{executor_id}/v2-write-attempts`
    CreateAttempt { executor_id: &'a str },
    /// `POST /api/v1/executors/{executor_id}/v2-write-attempts/{attempt_id}:presign`
    PresignAttempt {
        executor_id: &'a str,
        attempt_id: &'a str,
    },
    RegisterUploadSession {
        executor_id: &'a str,
        attempt_id: &'a str,
    },
    /// `POST /api/v1/executors/{executor_id}/v2-write-attempts/{attempt_id}:complete-upload`
    CompleteUpload {
        executor_id: &'a str,
        attempt_id: &'a str,
    },
    /// `POST /api/v1/executors/{executor_id}/v2-write-attempts/{attempt_id}:abandon`
    AbandonAttempt {
        executor_id: &'a str,
        attempt_id: &'a str,
    },
}

/// Operator-only V2 Cloudflare backup data-plane control routes
/// (`R2`, `V3`–`V6`, `G1`–`G4`, `K1`–`K4`, `B4`–`B5`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum CfDataPlaneOperatorRoute<'a> {
    /// `POST /api/v1/v2-cf-data-plane/attempts`
    AttemptsCollection,
    /// `GET /api/v1/v2-cf-data-plane/attempts/{attempt_id}`
    AttemptResource {
        attempt_id: &'a str,
    },
    /// `POST /api/v1/v2-cf-data-plane/attempts/{attempt_id}:mark-uploaded`
    MarkAttemptUploaded {
        attempt_id: &'a str,
    },
    /// `POST /api/v1/v2-cf-data-plane/attempts/{attempt_id}:publish`
    PublishAttempt {
        attempt_id: &'a str,
    },
    /// `POST /api/v1/v2-cf-data-plane/attempts/{attempt_id}:mark-dead`
    MarkAttemptDead {
        attempt_id: &'a str,
    },
    /// `POST /api/v1/v2-cf-data-plane/attempts/{attempt_id}/pins`
    CreateAttemptPin {
        attempt_id: &'a str,
    },
    /// `POST /api/v1/v2-cf-data-plane/attempt-pins/{pin_id}:release`
    ReleaseAttemptPin {
        pin_id: &'a str,
    },
    /// `GET /api/v1/v2-cf-data-plane/gc-authority`
    GcAuthority,
    /// `POST /api/v1/v2-cf-data-plane/gc-authority:update`
    UpdateGcAuthority,
    /// `POST /api/v1/v2-cf-data-plane/gc-sweeps:authorize`
    AuthorizeGcSweep,
    /// `POST /api/v1/v2-cf-data-plane/gc-sweeps/{decision_id}:confirm-absent`
    ConfirmGcSweepAbsent {
        decision_id: &'a str,
    },
    /// `POST /api/v1/v2-cf-data-plane/gc-sweeps/{decision_id}:supersede`
    SupersedeGcSweep {
        decision_id: &'a str,
    },
    /// `GET /api/v1/v2-cf-data-plane/keyring-cutover`
    KeyringCutoverState,
    /// `POST /api/v1/v2-cf-data-plane/keyring-cutover:transition`
    TransitionKeyringCutover,
    /// `POST /api/v1/v2-cf-data-plane/keyring-cutover/attested-keys`
    RegisterAttestedKey,
    /// `POST /api/v1/v2-cf-data-plane/keyring-cutover/attested-keys:retire`
    RetireAttestedKey,
    /// `GET|POST /api/v1/v2-cf-data-plane/refresh-interlocks`
    RefreshInterlocksCollection,
    /// `GET /api/v1/v2-cf-data-plane/refresh-interlocks/{refresh_op_id}`
    RefreshInterlockResource {
        refresh_op_id: &'a str,
    },
    /// `POST /api/v1/v2-cf-data-plane/refresh-interlocks/{refresh_op_id}:transition`
    TransitionRefreshInterlock {
        refresh_op_id: &'a str,
    },
    /// `POST /api/v1/v2-cf-data-plane/grants`
    IssueAttemptGrant,
    /// `POST /api/v1/v2-cf-data-plane/keyring-anchors`
    IssueKeyringAnchor,
    /// `GET /api/v1/v2-cf-data-plane/cost-perf-rollups`
    CostPerfRollupsCollection,
    /// `POST /api/v1/v2-cf-data-plane/cost-perf-rollups:evaluate`
    EvaluateCostPerfRollup,
    /// `GET /api/v1/v2-cf-data-plane/rollout-budget`
    RolloutBudget,
    /// Read-only Google-only migration policy overrides.
    GoogleMigrationProfile,
    /// Reserve one explicitly selected isolated canary generation.
    ReserveCanaryGeneration,
    /// `POST /api/v1/v2-cf-data-plane/rollout-budget:record-stop`
    RecordRolloutBudgetStop,
    ReconcileRolloutBudget,
    OpenAdmissionHold,
    ClearAdmissionHold,
    BootstrapCanaryIdentity,
    GetCanaryCapability,
    EnableCanaryCapability,
    OpenCanaryStagingTask {
        dataset_id: &'a str,
        generation_seq: u64,
    },
    FreezeCanaryPlan {
        dataset_id: &'a str,
        generation_seq: u64,
    },
    CommitCanaryGeneration {
        dataset_id: &'a str,
        generation_seq: u64,
    },
    CanaryRestoreAuthority {
        dataset_id: &'a str,
        generation_seq: u64,
    },
    /// Read-only resume status of one exact Phase 1 generation.
    CanaryGenerationStatus {
        dataset_id: &'a str,
        generation_seq: u64,
    },
    KeyringAudits,
    Scrubs,
    IssueScrub,
    ScrubResult {
        scrub_id: &'a str,
    },
    ScrubInconclusive {
        scrub_id: &'a str,
    },
    TempRetirementStatus,
    TempRetirementInitialize,
    TempRetirementDisarm,
    TempRetirementReconcile,
    TempRetirementRearm,
    TempResolveQuarantine {
        attempt_id: &'a str,
    },
    TempAbandonStarted {
        attempt_id: &'a str,
    },
    TempUnretire {
        attempt_id: &'a str,
    },
}

/// Shadow actions have a separate scoped bearer and freeze authority.
pub(crate) fn is_shadow_tuning_route(path: &str) -> bool {
    carrack_backup_contract::ai_tuning::shadow::ShadowTuningAction::from_path(path).is_some()
}

/// Scoped Tier-1 AI-safe parameter tuning routes (`/api/v1/tuning*`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Tier1TuningRoute {
    /// `GET /api/v1/tuning/diagnostics`
    Diagnostics,
    /// `POST /api/v1/tuning:preview`
    Preview,
    /// `POST /api/v1/tuning:apply`
    Apply,
    /// `POST /api/v1/tuning:rollback`
    Rollback,
    /// `POST /api/v1/tuning:promote-lkg`
    PromoteLkg,
    /// `POST /api/v1/tuning:freeze` (operator `CONTROL_API_TOKEN` only)
    Freeze,
    /// `POST /api/v1/tuning:unfreeze` (operator `CONTROL_API_TOKEN` only)
    Unfreeze,
    /// `POST /api/v1/tuning:set-worker-capabilities` (operator `CONTROL_API_TOKEN` only, R7-M6)
    SetWorkerCapabilities,
    /// `POST /api/v1/tuning:reset-baseline` (operator `CONTROL_API_TOKEN` only, R11-H4)
    ResetBaseline,
}

impl Tier1TuningRoute {
    /// Returns `true` iff `TUNER_API_TOKEN` is allowed on this route.
    /// `:freeze`, `:unfreeze`, `:set-worker-capabilities`, and `:reset-baseline`
    /// strictly require operator `CONTROL_API_TOKEN`.
    #[must_use]
    pub const fn allows_tuner_token(self) -> bool {
        !matches!(
            self,
            Self::Freeze | Self::Unfreeze | Self::SetWorkerCapabilities | Self::ResetBaseline
        )
    }
}

/// Parses a `/api/v1/tuning*` Tier-1 AI-safe tuning route.
#[must_use]
pub(crate) fn parse_tier1_tuning_route(path: &str) -> Option<Tier1TuningRoute> {
    match path {
        "/api/v1/tuning/diagnostics" => Some(Tier1TuningRoute::Diagnostics),
        "/api/v1/tuning:preview" => Some(Tier1TuningRoute::Preview),
        "/api/v1/tuning:apply" => Some(Tier1TuningRoute::Apply),
        "/api/v1/tuning:rollback" => Some(Tier1TuningRoute::Rollback),
        "/api/v1/tuning:promote-lkg" => Some(Tier1TuningRoute::PromoteLkg),
        "/api/v1/tuning:freeze" => Some(Tier1TuningRoute::Freeze),
        "/api/v1/tuning:unfreeze" => Some(Tier1TuningRoute::Unfreeze),
        "/api/v1/tuning:set-worker-capabilities" => Some(Tier1TuningRoute::SetWorkerCapabilities),
        "/api/v1/tuning:reset-baseline" => Some(Tier1TuningRoute::ResetBaseline),
        _ => None,
    }
}

impl CfDataPlaneOperatorRoute<'_> {
    /// Returns `true` iff this route belongs strictly to the refresh-interlock surface
    /// where `CONTROL_REFRESH_INTERLOCK_TOKEN` is accepted alongside `CONTROL_API_TOKEN`.
    #[must_use]
    pub const fn is_refresh_interlock_route(&self) -> bool {
        matches!(
            self,
            Self::RefreshInterlocksCollection
                | Self::RefreshInterlockResource { .. }
                | Self::TransitionRefreshInterlock { .. }
        )
    }
}

pub(crate) fn valid_attempt_id(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value != "."
        && value != ".."
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub(crate) fn valid_colon_control_id(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value != "."
        && value != ".."
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

pub(crate) fn parse_executor_v1_health_path(path: &str) -> Option<&str> {
    let id = path
        .strip_prefix("/api/v1/executors/")?
        .strip_suffix("/v1-health")?;
    valid_executor_id(id).then_some(id)
}

/// The dedicated signed selected-work lane is deliberately not a legacy
/// task-claim action or an operator action.
pub(crate) fn parse_executor_shadow_work_path(path: &str) -> Option<&str> {
    let id = path
        .strip_prefix("/api/v1/executors/")?
        .strip_suffix("/v2-shadow-work:next")?;
    valid_executor_id(id).then_some(id)
}

/// Wave 1 shadow routes are separate from historical canary authority and
/// from the refresh-interlock and Tier-1 tuner bearer surfaces.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum ShadowOperatorRoute<'a> {
    CreateEnrollment,
    PreviewPolicy,
    ApprovePolicy,
    ActivateEnrollment,
    SetPolicyState,
    PauseEnrollment,
    SetCapability,
    SealBaseline,
    EnrollmentStatus(&'a str),
    EnrollmentHealth(&'a str),
    Reserve,
    FenceAbandonment,
    Commit,
    GenerationStatus(crate::cf_v2_phase1_common::shadow::ReservationRef),
    GenerationAuthority(crate::cf_v2_phase1_common::shadow::ReservationRef),
    KeyringAudit,
    DrillReceipt,
    ReleaseOrchestrationHold,
    MeterObservation,
    HeadroomObservation,
    RetirementStatus,
    RetirementTransition,
}

impl ShadowOperatorRoute<'_> {
    pub(crate) fn method(&self) -> worker::Method {
        match self {
            Self::EnrollmentStatus(_)
            | Self::EnrollmentHealth(_)
            | Self::GenerationStatus(_)
            | Self::GenerationAuthority(_)
            | Self::RetirementStatus => worker::Method::Get,
            _ => worker::Method::Post,
        }
    }
}

pub(crate) fn parse_shadow_operator_route(path: &str) -> Option<ShadowOperatorRoute<'_>> {
    use ShadowOperatorRoute as Route;
    let remainder = path.strip_prefix("/api/v1/v2-cf-data-plane/")?;
    let segments = remainder.split('/').collect::<Vec<_>>();
    match segments.as_slice() {
        ["shadow-enrollments:create"] => Some(Route::CreateEnrollment),
        ["shadow-enrollments:preview"] => Some(Route::PreviewPolicy),
        ["shadow-enrollments:approve"] => Some(Route::ApprovePolicy),
        ["shadow-enrollments:activate"] => Some(Route::ActivateEnrollment),
        ["shadow-enrollments:state"] => Some(Route::SetPolicyState),
        ["shadow-enrollments:pause"] => Some(Route::PauseEnrollment),
        ["shadow-capabilities:update"] => Some(Route::SetCapability),
        ["shadow-baseline:seal"] => Some(Route::SealBaseline),
        ["shadow-enrollments", id, "status"] if valid_colon_control_id(id) => {
            Some(Route::EnrollmentStatus(id))
        }
        ["shadow-enrollments", id, "health"] if valid_colon_control_id(id) => {
            Some(Route::EnrollmentHealth(id))
        }
        ["shadow-reservations:reserve"] => Some(Route::Reserve),
        ["shadow-reservations:abandon"] => Some(Route::FenceAbandonment),
        ["shadow-generations:commit"] => Some(Route::Commit),
        [
            resource @ ("shadow-reservations" | "shadow-generations"),
            enrollment_id,
            raw_seq,
            reservation_id,
            action,
        ] if valid_colon_control_id(enrollment_id) && valid_colon_control_id(reservation_id) => {
            let generation_seq = raw_seq.parse::<u64>().ok()?;
            if generation_seq == 0
                || generation_seq > MAX_D1_SAFE_INTEGER
                || *raw_seq != generation_seq.to_string()
            {
                return None;
            }
            let exact = crate::cf_v2_phase1_common::shadow::ReservationRef {
                enrollment_id: (*enrollment_id).into(),
                reservation_id: (*reservation_id).into(),
                generation_seq,
            };
            match (*resource, *action) {
                (_, "status") => Some(Route::GenerationStatus(exact)),
                ("shadow-generations", "authority") => Some(Route::GenerationAuthority(exact)),
                _ => None,
            }
        }
        ["shadow-keyring-audits"] => Some(Route::KeyringAudit),
        ["shadow-drills:record"] => Some(Route::DrillReceipt),
        ["shadow-orchestration-holds:release"] => Some(Route::ReleaseOrchestrationHold),
        ["shadow-meter-observations"] => Some(Route::MeterObservation),
        ["shadow-headroom-observations"] => Some(Route::HeadroomObservation),
        ["shadow-retirement", "status"] => Some(Route::RetirementStatus),
        ["shadow-retirement:transition"] => Some(Route::RetirementTransition),
        _ => None,
    }
}

/// Parse executor-signed V2 Cloudflare staging attempt routes.
#[must_use]
pub(crate) fn parse_executor_cf_staging_route(path: &str) -> Option<ExecutorCfStagingRoute<'_>> {
    let remainder = path.strip_prefix("/api/v1/executors/")?;
    let segments = remainder.split('/').collect::<Vec<_>>();
    match segments.as_slice() {
        [executor_id, "v2-write-attempts"] if valid_executor_id(executor_id) => {
            Some(ExecutorCfStagingRoute::CreateAttempt { executor_id })
        }
        [executor_id, "v2-write-attempts", attempt_action] if valid_executor_id(executor_id) => {
            if let Some(attempt_id) = attempt_action.strip_suffix(":register-upload-session") {
                return valid_attempt_id(attempt_id).then_some(
                    ExecutorCfStagingRoute::RegisterUploadSession {
                        executor_id,
                        attempt_id,
                    },
                );
            }
            if let Some(attempt_id) = attempt_action.strip_suffix(":presign") {
                return valid_attempt_id(attempt_id).then_some(
                    ExecutorCfStagingRoute::PresignAttempt {
                        executor_id,
                        attempt_id,
                    },
                );
            }
            if let Some(attempt_id) = attempt_action.strip_suffix(":complete-upload") {
                return valid_attempt_id(attempt_id).then_some(
                    ExecutorCfStagingRoute::CompleteUpload {
                        executor_id,
                        attempt_id,
                    },
                );
            }
            if let Some(attempt_id) = attempt_action.strip_suffix(":abandon") {
                return valid_attempt_id(attempt_id).then_some(
                    ExecutorCfStagingRoute::AbandonAttempt {
                        executor_id,
                        attempt_id,
                    },
                );
            }
            None
        }
        _ => None,
    }
}

/// Parse operator-only V2 Cloudflare backup data-plane routes.
#[must_use]
#[expect(
    clippy::too_many_lines,
    reason = "exact closed V2 operator route parsing"
)]
pub(crate) fn parse_cf_data_plane_operator_route(
    path: &str,
) -> Option<CfDataPlaneOperatorRoute<'_>> {
    let remainder = path.strip_prefix("/api/v1/v2-cf-data-plane/")?;
    let segments = remainder.split('/').collect::<Vec<_>>();
    match segments.as_slice() {
        ["attempts"] => Some(CfDataPlaneOperatorRoute::AttemptsCollection),
        ["attempts", segment] => {
            if let Some(attempt_id) = segment.strip_suffix(":mark-uploaded") {
                return valid_attempt_id(attempt_id)
                    .then_some(CfDataPlaneOperatorRoute::MarkAttemptUploaded { attempt_id });
            }
            if let Some(attempt_id) = segment.strip_suffix(":publish") {
                return valid_attempt_id(attempt_id)
                    .then_some(CfDataPlaneOperatorRoute::PublishAttempt { attempt_id });
            }
            if let Some(attempt_id) = segment.strip_suffix(":mark-dead") {
                return valid_attempt_id(attempt_id)
                    .then_some(CfDataPlaneOperatorRoute::MarkAttemptDead { attempt_id });
            }
            valid_attempt_id(segment).then_some(CfDataPlaneOperatorRoute::AttemptResource {
                attempt_id: segment,
            })
        }
        ["attempts", attempt_id, "pins"] if valid_attempt_id(attempt_id) => {
            Some(CfDataPlaneOperatorRoute::CreateAttemptPin { attempt_id })
        }
        ["attempt-pins", pin_action] => {
            let pin_id = pin_action.strip_suffix(":release")?;
            valid_colon_control_id(pin_id)
                .then_some(CfDataPlaneOperatorRoute::ReleaseAttemptPin { pin_id })
        }
        ["gc-authority"] => Some(CfDataPlaneOperatorRoute::GcAuthority),
        ["gc-authority:update"] => Some(CfDataPlaneOperatorRoute::UpdateGcAuthority),
        ["gc-sweeps:authorize"] => Some(CfDataPlaneOperatorRoute::AuthorizeGcSweep),
        ["gc-sweeps", decision_action] => {
            if let Some(decision_id) = decision_action.strip_suffix(":confirm-absent") {
                return valid_colon_control_id(decision_id)
                    .then_some(CfDataPlaneOperatorRoute::ConfirmGcSweepAbsent { decision_id });
            }
            if let Some(decision_id) = decision_action.strip_suffix(":supersede") {
                return valid_colon_control_id(decision_id)
                    .then_some(CfDataPlaneOperatorRoute::SupersedeGcSweep { decision_id });
            }
            None
        }
        ["keyring-cutover"] => Some(CfDataPlaneOperatorRoute::KeyringCutoverState),
        ["keyring-cutover:transition"] => Some(CfDataPlaneOperatorRoute::TransitionKeyringCutover),
        ["keyring-cutover", "attested-keys"] => Some(CfDataPlaneOperatorRoute::RegisterAttestedKey),
        ["keyring-cutover", "attested-keys:retire"] => {
            Some(CfDataPlaneOperatorRoute::RetireAttestedKey)
        }
        ["refresh-interlocks"] => Some(CfDataPlaneOperatorRoute::RefreshInterlocksCollection),
        ["refresh-interlocks", op_action] => {
            if let Some(refresh_op_id) = op_action.strip_suffix(":transition") {
                return valid_colon_control_id(refresh_op_id).then_some(
                    CfDataPlaneOperatorRoute::TransitionRefreshInterlock { refresh_op_id },
                );
            }
            valid_colon_control_id(op_action).then_some(
                CfDataPlaneOperatorRoute::RefreshInterlockResource {
                    refresh_op_id: op_action,
                },
            )
        }
        ["grants"] => Some(CfDataPlaneOperatorRoute::IssueAttemptGrant),
        ["keyring-anchors"] => Some(CfDataPlaneOperatorRoute::IssueKeyringAnchor),
        ["cost-perf-rollups"] => Some(CfDataPlaneOperatorRoute::CostPerfRollupsCollection),
        ["cost-perf-rollups:evaluate"] => Some(CfDataPlaneOperatorRoute::EvaluateCostPerfRollup),
        ["rollout-budget"] => Some(CfDataPlaneOperatorRoute::RolloutBudget),
        ["google-migration-profile"] => Some(CfDataPlaneOperatorRoute::GoogleMigrationProfile),
        ["canary:bootstrap-identity"] => Some(CfDataPlaneOperatorRoute::BootstrapCanaryIdentity),
        ["canary-capabilities"] => Some(CfDataPlaneOperatorRoute::GetCanaryCapability),
        ["canary-capabilities:enable"] => Some(CfDataPlaneOperatorRoute::EnableCanaryCapability),
        ["scrubs"] => Some(CfDataPlaneOperatorRoute::Scrubs),
        ["scrubs:issue"] => Some(CfDataPlaneOperatorRoute::IssueScrub),
        ["scrubs", action] => {
            if let Some(scrub_id) = action.strip_suffix(":inconclusive") {
                valid_attempt_id(scrub_id)
                    .then_some(CfDataPlaneOperatorRoute::ScrubInconclusive { scrub_id })
            } else {
                let scrub_id = action.strip_suffix(":result")?;
                valid_attempt_id(scrub_id)
                    .then_some(CfDataPlaneOperatorRoute::ScrubResult { scrub_id })
            }
        }
        ["temp-retirement", "status"] => Some(CfDataPlaneOperatorRoute::TempRetirementStatus),
        ["temp-retirement:initialize"] => Some(CfDataPlaneOperatorRoute::TempRetirementInitialize),
        ["temp-retirement:disarm"] => Some(CfDataPlaneOperatorRoute::TempRetirementDisarm),
        ["temp-retirement", "status:reconcile"] => {
            Some(CfDataPlaneOperatorRoute::TempRetirementReconcile)
        }
        ["temp-retirement:rearm"] => Some(CfDataPlaneOperatorRoute::TempRetirementRearm),
        ["temp-retirements", action] => {
            if let Some(attempt_id) = action.strip_suffix(":abandon-started") {
                return valid_attempt_id(attempt_id)
                    .then_some(CfDataPlaneOperatorRoute::TempAbandonStarted { attempt_id });
            }
            if let Some(attempt_id) = action.strip_suffix(":resolve-quarantine") {
                return valid_attempt_id(attempt_id)
                    .then_some(CfDataPlaneOperatorRoute::TempResolveQuarantine { attempt_id });
            }
            let attempt_id = action.strip_suffix(":unretire")?;
            valid_attempt_id(attempt_id)
                .then_some(CfDataPlaneOperatorRoute::TempUnretire { attempt_id })
        }
        ["keyring-audits"] => Some(CfDataPlaneOperatorRoute::KeyringAudits),
        ["generations", dataset_id, action] if valid_attempt_id(dataset_id) => {
            let (raw_seq, action) = action.split_once(':')?;
            let generation_seq = raw_seq.parse::<u64>().ok()?;
            if generation_seq == 0 || raw_seq != generation_seq.to_string() {
                return None;
            }
            match action {
                "open-staging-task" => Some(CfDataPlaneOperatorRoute::OpenCanaryStagingTask {
                    dataset_id,
                    generation_seq,
                }),
                "freeze-plan" => Some(CfDataPlaneOperatorRoute::FreezeCanaryPlan {
                    dataset_id,
                    generation_seq,
                }),
                "commit" => Some(CfDataPlaneOperatorRoute::CommitCanaryGeneration {
                    dataset_id,
                    generation_seq,
                }),
                _ => None,
            }
        }
        ["generations", dataset_id, raw_seq, "status"] if valid_attempt_id(dataset_id) => {
            let generation_seq = raw_seq.parse::<u64>().ok()?;
            (generation_seq > 0 && *raw_seq == generation_seq.to_string()).then_some(
                CfDataPlaneOperatorRoute::CanaryGenerationStatus {
                    dataset_id,
                    generation_seq,
                },
            )
        }
        ["generations", dataset_id, raw_seq, "restore-authority"]
            if valid_attempt_id(dataset_id) =>
        {
            let generation_seq = raw_seq.parse::<u64>().ok()?;
            (generation_seq > 0 && *raw_seq == generation_seq.to_string()).then_some(
                CfDataPlaneOperatorRoute::CanaryRestoreAuthority {
                    dataset_id,
                    generation_seq,
                },
            )
        }
        ["generations:reserve-canary"] => Some(CfDataPlaneOperatorRoute::ReserveCanaryGeneration),
        ["rollout-budget:reconcile"] => Some(CfDataPlaneOperatorRoute::ReconcileRolloutBudget),
        ["admission-holds:open"] => Some(CfDataPlaneOperatorRoute::OpenAdmissionHold),
        ["admission-holds:clear"] => Some(CfDataPlaneOperatorRoute::ClearAdmissionHold),
        ["rollout-budget:record-stop"] => Some(CfDataPlaneOperatorRoute::RecordRolloutBudgetStop),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_exact_revision_routes() {
        assert_eq!(
            parse_preset_route("/api/v1/automation-presets/production/revisions"),
            Some(PresetRoute::Revisions {
                preset_id: "production".into()
            })
        );
        assert_eq!(
            parse_preset_route("/api/v1/automation-presets/production/revisions/2:activate"),
            Some(PresetRoute::Revision {
                preset_id: "production".into(),
                revision: 2,
                activate: true
            })
        );
    }

    #[test]
    fn parses_only_exact_alert_query_routes() {
        assert_eq!(
            parse_alert_query_route("/api/v1/alerts/activity"),
            Some(AlertQueryRoute::Activity)
        );
        assert_eq!(
            parse_alert_query_route("/api/v1/executor-health-monitor-policy"),
            Some(AlertQueryRoute::HealthPolicy)
        );
        assert_eq!(parse_alert_query_route("/api/v1/alerts/other"), None);
    }

    #[test]
    fn browser_mutation_routes_are_exact_and_typed() {
        assert_eq!(
            parse_browser_mutation_route("/api/v1/browser/lifecycle-monitor-policy"),
            Some(BrowserMutationRoute::LifecyclePolicy)
        );
        assert_eq!(
            parse_browser_mutation_route(
                "/api/v1/browser/alerts/alert_runtime_executor:acknowledge"
            ),
            Some(BrowserMutationRoute::AcknowledgeAlert(
                "alert_runtime_executor".to_owned()
            ))
        );
        assert!(parse_browser_mutation_route("/api/v1/browser/alerts/a/b:acknowledge").is_none());
        assert!(parse_browser_mutation_route("/api/v1/browser/alerts/a:resolve").is_none());
    }

    #[test]
    fn alert_acknowledgement_path_is_one_safe_segment() {
        assert_eq!(
            parse_alert_acknowledgement_path("/api/v1/alerts/alert_runtime_executor:acknowledge"),
            Some("alert_runtime_executor")
        );
        assert_eq!(
            parse_alert_acknowledgement_path("/api/v1/alerts/a/b:acknowledge"),
            None
        );
        assert_eq!(
            parse_alert_acknowledgement_path("/api/v1/alerts/a:other"),
            None
        );
    }

    #[test]
    fn alert_resource_path_is_exact_and_read_only() {
        assert_eq!(
            parse_alert_resource_path("/api/v1/alerts/alert_runtime_recovery"),
            Some("alert_runtime_recovery")
        );
        assert_eq!(
            parse_alert_resource_path("/api/v1/alerts/alert_runtime_recovery:acknowledge"),
            None
        );
        assert_eq!(
            parse_alert_resource_path("/api/v1/alerts/alert/runtime"),
            None
        );
        assert_eq!(parse_alert_resource_path("/api/v1/alerts/activity"), None);
    }

    #[test]
    fn operator_intent_path_requires_exact_lowercase_digest() {
        assert!(
            parse_operator_intent_path(
                "/api/v1/operator-intents/intent_0123456789abcdef0123456789abcdef01234567"
            )
            .is_some()
        );
        assert!(parse_operator_intent_path("/api/v1/operator-intents/not-an-intent").is_none());
        assert_eq!(
            parse_sample_campaign_promotion_path(
                "/api/v1/operator-intents/intent_0123456789abcdef0123456789abcdef01234567:promote-sample-campaign"
            ),
            Some("intent_0123456789abcdef0123456789abcdef01234567")
        );
        assert_eq!(
            parse_executor_drain_apply_path(
                "/api/v1/operator-intents/intent_0123456789abcdef0123456789abcdef01234567:apply-executor-drain"
            ),
            Some("intent_0123456789abcdef0123456789abcdef01234567")
        );
        assert_eq!(
            parse_hawk_registration_apply_path(
                "/api/v1/operator-intents/intent_0123456789abcdef0123456789abcdef01234567:apply-hawk-registration"
            ),
            Some("intent_0123456789abcdef0123456789abcdef01234567")
        );
        assert_eq!(
            parse_catalog_bootstrap_apply_path(
                "/api/v1/operator-intents/intent_0123456789abcdef0123456789abcdef01234567:apply-catalog-bootstrap"
            ),
            Some("intent_0123456789abcdef0123456789abcdef01234567")
        );
        assert_eq!(
            parse_catalog_object_set_import_apply_path(
                "/api/v1/operator-intents/intent_0123456789abcdef0123456789abcdef01234567:apply-catalog-object-set-import"
            ),
            Some("intent_0123456789abcdef0123456789abcdef01234567")
        );
        assert_eq!(
            parse_catalog_policy_update_apply_path(
                "/api/v1/operator-intents/intent_0123456789abcdef0123456789abcdef01234567:apply-catalog-policy-update"
            ),
            Some("intent_0123456789abcdef0123456789abcdef01234567")
        );
        assert_eq!(
            parse_catalog_raw_transfer_policy_apply_path(
                "/api/v1/operator-intents/intent_0123456789abcdef0123456789abcdef01234567:apply-catalog-raw-transfer-policy"
            ),
            Some("intent_0123456789abcdef0123456789abcdef01234567")
        );
        assert_eq!(
            parse_release_deployment_action_path(
                "/api/v1/operator-intents/intent_0123456789abcdef0123456789abcdef01234567:approve-release"
            ),
            Some((
                "intent_0123456789abcdef0123456789abcdef01234567",
                "approve-release"
            ))
        );
    }

    #[test]
    fn sample_task_compile_requires_disposable_plan_identity() {
        assert_eq!(
            parse_sample_task_compile_path(
                "/api/v1/executor-provider-operation-plans/scpo_0123456789abcdef0123456789abcdef01234567:compile-sample-task"
            ),
            Some("scpo_0123456789abcdef0123456789abcdef01234567")
        );
        assert!(parse_sample_task_compile_path(
            "/api/v1/executor-provider-operation-plans/epo_0123456789abcdef0123456789abcdef01234567:compile-sample-task"
        )
        .is_none());
    }

    #[test]
    fn rejects_path_injection_and_zero_revision() {
        assert_eq!(
            parse_preset_route("/api/v1/automation-presets/../revisions"),
            None
        );
        assert_eq!(
            parse_preset_route("/api/v1/automation-presets/production/revisions/0"),
            None
        );
        assert_eq!(
            parse_preset_route("/api/v1/automation-presets/production/revisions/9007199254740992"),
            None
        );
        assert_eq!(
            parse_preset_route("/api/v1/automation-presets/production/revisions/2/delete"),
            None
        );
    }

    #[test]
    fn task_path_requires_one_exact_lowercase_digest() {
        assert_eq!(
            parse_task_path("/api/v1/tasks/task_0123456789abcdef0123456789abcdef01234567"),
            Some("task_0123456789abcdef0123456789abcdef01234567")
        );
        assert_eq!(
            parse_task_path("/api/v1/tasks/task_0123456789ABCDEF0123456789abcdef01234567"),
            None
        );
        assert_eq!(
            parse_task_path("/api/v1/tasks/task_0123456789abcdef0123456789abcdef01234567/members"),
            None
        );
    }

    #[test]
    fn relay_task_compile_path_is_exact_and_bounded() {
        assert_eq!(
            parse_relay_task_compile_path(
                "/api/v1/delta-sets/runtime-delta-0001:compile-relay-task"
            ),
            Some("runtime-delta-0001")
        );
        assert_eq!(
            parse_relay_task_compile_path("/api/v1/delta-sets/../runtime:compile-relay-task"),
            None
        );
        assert_eq!(
            parse_relay_task_compile_path("/api/v1/delta-sets/runtime-delta-0001:compile-task"),
            None
        );
    }

    #[test]
    fn executor_task_routes_are_exact_and_typed() {
        let task = "task_0123456789abcdef0123456789abcdef01234567";
        assert_eq!(
            parse_executor_task_claim_path("/api/v1/executors/tokyo-1/tasks:claim"),
            Some("tokyo-1")
        );
        assert_eq!(
            parse_executor_task_claim_path("/api/v1/executors/Tokyo/tasks:claim"),
            None
        );
        assert_eq!(
            parse_executor_task_path(&format!("/api/v1/executors/tokyo-1/tasks/{task}:lease")),
            Some(("tokyo-1", task, ExecutorTaskAction::Lease))
        );
        assert_eq!(
            parse_executor_task_path(&format!("/api/v1/executors/tokyo-1/tasks/{task}:renew")),
            Some(("tokyo-1", task, ExecutorTaskAction::Renew))
        );
        assert_eq!(
            parse_executor_task_path(&format!("/api/v1/executors/tokyo-1/tasks/{task}:result")),
            Some(("tokyo-1", task, ExecutorTaskAction::Result))
        );
        assert_eq!(
            parse_executor_task_path(&format!(
                "/api/v1/executors/tokyo-1/tasks/{task}:credentials"
            )),
            Some(("tokyo-1", task, ExecutorTaskAction::Credentials))
        );
        assert_eq!(
            parse_executor_task_path(&format!(
                "/api/v1/executors/hawk/tasks/{task}:materialization"
            )),
            Some(("hawk", task, ExecutorTaskAction::Materialization))
        );
        assert_eq!(
            parse_executor_task_path(&format!(
                "/api/v1/executors/hawk/tasks/{task}:materialization-credentials"
            )),
            Some(("hawk", task, ExecutorTaskAction::MaterializationCredentials))
        );
        for (suffix, action) in [
            (
                "backup-content-receipt-page",
                ExecutorTaskAction::BackupContentReceiptPage,
            ),
            (
                "backup-replica-index-page",
                ExecutorTaskAction::BackupReplicaIndexPage,
            ),
            (
                "backup-replica-index-receipt-page",
                ExecutorTaskAction::BackupReplicaIndexReceiptPage,
            ),
            ("backup-replica-root", ExecutorTaskAction::BackupReplicaRoot),
            (
                "backup-vfs-evidence-page",
                ExecutorTaskAction::BackupVfsEvidencePage,
            ),
        ] {
            assert_eq!(
                parse_executor_task_path(&format!("/api/v1/executors/hawk/tasks/{task}:{suffix}")),
                Some(("hawk", task, action))
            );
        }
        assert_eq!(
            parse_executor_task_path(&format!("/api/v1/executors/Tokyo/tasks/{task}:lease")),
            None
        );
        assert_eq!(
            parse_executor_task_path(&format!("/api/v1/executors/tokyo-1/tasks/{task}:release")),
            None
        );
    }

    #[test]
    fn executor_command_routes_are_exact_and_identity_bound() {
        let command = "cmd_0123456789abcdef0123456789abcdef01234567";
        assert_eq!(
            parse_executor_command_path("/api/v1/agents/hawk/commands"),
            Some(ExecutorCommandRoute::List("hawk".to_owned()))
        );
        assert_eq!(
            parse_executor_command_path(&format!("/api/v1/agents/hawk/commands/{command}:accept")),
            Some(ExecutorCommandRoute::Accept {
                executor_id: "hawk".to_owned(),
                command_id: command.to_owned(),
            })
        );
        assert_eq!(
            parse_executor_command_path(&format!("/api/v1/agents/hawk/commands/{command}:running")),
            Some(ExecutorCommandRoute::Running {
                executor_id: "hawk".to_owned(),
                command_id: command.to_owned(),
            })
        );
        assert_eq!(
            parse_executor_command_path(&format!("/api/v1/agents/hawk/commands/{command}:result")),
            Some(ExecutorCommandRoute::Result {
                executor_id: "hawk".to_owned(),
                command_id: command.to_owned(),
            })
        );
        assert_eq!(
            parse_executor_command_path(
                "/api/v1/agents/hawk/commands/cmd_0123456789ABCDEF0123456789abcdef01234567:accept"
            ),
            None
        );
        assert_eq!(
            parse_executor_command_path("/api/v1/agents/../commands"),
            None
        );
        assert_eq!(
            parse_executor_command_path("/api/v1/agents/hawk/commands/extra"),
            None
        );
    }

    #[test]
    fn executor_connect_path_is_exact() {
        assert_eq!(
            parse_executor_connect_path("/api/v1/agents/hawk/connect"),
            Some("hawk")
        );
        assert_eq!(
            parse_executor_connect_path("/api/v1/agents/hawk/connect/"),
            None
        );
        assert_eq!(
            parse_executor_connect_path("/api/v1/agents/Hawk/connect"),
            None
        );
    }

    #[test]
    fn materialization_claim_route_is_exact() {
        assert_eq!(
            parse_materialization_claim_path("/api/v1/executors/hawk/materializations:claim"),
            Some("hawk")
        );
        assert_eq!(
            parse_materialization_claim_path("/api/v1/executors/../materializations:claim"),
            None
        );
    }

    #[test]
    fn executor_state_route_is_exact() {
        assert_eq!(
            parse_executor_state_path("/api/v1/executors/runtime-executor/state"),
            Some("runtime-executor")
        );
        assert_eq!(
            parse_executor_state_path("/api/v1/executors/runtime-executor/state/more"),
            None
        );
    }

    #[test]
    fn enrollment_connect_route_is_exact() {
        let enrollment = "enroll_0123456789abcdef0123456789abcdef01234567";
        assert_eq!(
            parse_enrollment_connect_path(&format!(
                "/api/v1/executor-enrollments/{enrollment}/connect"
            )),
            Some(enrollment)
        );
        assert_eq!(
            parse_enrollment_connect_path(&format!(
                "/api/v1/executor-enrollments/{enrollment}/connect/more"
            )),
            None
        );
    }

    #[test]
    fn enrollment_operator_routes_are_exact() {
        let enrollment = "enroll_0123456789abcdef0123456789abcdef01234567";
        assert_eq!(
            parse_enrollment_operator_path(&format!("/api/v1/executor-enrollments/{enrollment}")),
            Some((enrollment, EnrollmentOperatorAction::Get))
        );
        assert_eq!(
            parse_enrollment_operator_path(&format!(
                "/api/v1/executor-enrollments/{enrollment}:revoke"
            )),
            Some((enrollment, EnrollmentOperatorAction::Revoke))
        );
        assert_eq!(
            parse_enrollment_operator_path(&format!(
                "/api/v1/executor-enrollments/{enrollment}/connect"
            )),
            None
        );
    }

    #[test]
    fn generation_revoke_route_is_exact() {
        assert_eq!(
            parse_generation_revoke_path("/api/v1/executors/runtime-executor/generations/1:revoke"),
            Some(("runtime-executor", 1))
        );
        assert_eq!(
            parse_generation_revoke_path("/api/v1/executors/runtime-executor/generations/0:revoke"),
            None
        );
        assert_eq!(
            parse_generation_revoke_path(
                "/api/v1/executors/runtime-executor/generations/1:revoke/more"
            ),
            None
        );
    }

    #[test]
    fn retirement_readiness_route_is_exact() {
        assert_eq!(
            parse_retirement_readiness_path(
                "/api/v1/executors/runtime-executor/generations/2/retirement-readiness"
            ),
            Some(("runtime-executor", 2))
        );
        assert_eq!(
            parse_retirement_readiness_path(
                "/api/v1/executors/runtime-executor/generations/0/retirement-readiness"
            ),
            None
        );
        assert_eq!(
            parse_retirement_readiness_path(
                "/api/v1/executors/runtime-executor/generations/2/retirement-readiness/more"
            ),
            None
        );
    }

    #[test]
    fn retirement_plan_route_is_exact_and_generation_bound() {
        assert_eq!(
            parse_retirement_plan_path(
                "/api/v1/executors/runtime-executor/generations/2:plan-retirement"
            ),
            Some(("runtime-executor", 2))
        );
        assert_eq!(
            parse_retirement_plan_path(
                "/api/v1/executors/runtime-executor/generations/0:plan-retirement"
            ),
            None
        );
        assert_eq!(
            parse_retirement_plan_path(
                "/api/v1/executors/runtime-executor/generations/2:plan-retirement/more"
            ),
            None
        );
    }

    #[test]
    fn retirement_plan_resource_actions_are_exact() {
        let plan = "retire_0123456789abcdef0123456789abcdef01234567";
        assert_eq!(
            parse_retirement_plan_resource_path(&format!(
                "/api/v1/executor-retirement-plans/{plan}"
            )),
            Some((plan, None))
        );
        assert_eq!(
            parse_retirement_plan_resource_path(&format!(
                "/api/v1/executor-retirement-plans/{plan}:approve"
            )),
            Some((plan, Some("approve")))
        );
        assert_eq!(
            parse_retirement_plan_resource_path(&format!(
                "/api/v1/executor-retirement-plans/{plan}:result"
            )),
            Some((plan, Some("result")))
        );
        assert_eq!(
            parse_retirement_plan_resource_path(&format!(
                "/api/v1/executor-retirement-plans/{plan}:reconcile-inventory"
            )),
            Some((plan, Some("reconcile-inventory")))
        );
        assert_eq!(
            parse_retirement_plan_resource_path(&format!(
                "/api/v1/executor-retirement-plans/{plan}:observe-inventory"
            )),
            Some((plan, Some("observe-inventory")))
        );
        assert_eq!(
            parse_retirement_plan_resource_path(&format!(
                "/api/v1/executor-retirement-plans/{plan}:plan-recovery"
            )),
            Some((plan, Some("plan-recovery")))
        );
        let recovery = "retire_recovery_0123456789abcdef0123456789abcdef01234567";
        assert_eq!(
            parse_retirement_recovery_path(&format!(
                "/api/v1/executor-retirement-recovery-plans/{recovery}"
            )),
            Some((recovery, None))
        );
        assert_eq!(
            parse_retirement_recovery_path(&format!(
                "/api/v1/executor-retirement-recovery-plans/{recovery}:approve"
            )),
            Some((recovery, Some("approve")))
        );
        assert_eq!(
            parse_retirement_plan_resource_path(&format!(
                "/api/v1/executor-retirement-plans/{plan}:claim/more"
            )),
            None
        );
    }

    #[test]
    fn inventory_routes_are_exact_and_bounded() {
        assert_eq!(
            parse_inventory_route("/api/v1/executors"),
            Some(InventoryRoute::Executors)
        );
        assert_eq!(
            parse_inventory_route("/api/v1/executor-identities"),
            Some(InventoryRoute::Identities)
        );
        assert_eq!(
            parse_inventory_route("/api/v1/executor-health"),
            Some(InventoryRoute::Health)
        );
        assert_eq!(
            parse_inventory_route("/api/v1/executor-providers"),
            Some(InventoryRoute::Providers)
        );
        assert_eq!(
            parse_inventory_route("/api/v1/executor-providers/aws-lightsail"),
            Some(InventoryRoute::Provider("aws-lightsail".into()))
        );
        assert_eq!(
            parse_inventory_route("/api/v1/executor-pools/realtime-tokyo"),
            Some(InventoryRoute::Pool("realtime-tokyo".into()))
        );
        assert_eq!(
            parse_inventory_route("/api/v1/executor-pools/pool/escape"),
            None
        );
    }

    #[test]
    fn pool_reconciliation_route_is_one_typed_action() {
        assert_eq!(
            parse_pool_reconciliation_path(
                "/api/v1/executor-pools/runtime-recorders:reconcile-plan"
            ),
            Some("runtime-recorders")
        );
        assert_eq!(
            parse_pool_reconciliation_path(
                "/api/v1/executor-pools/runtime-recorders:reconcile-plan/more"
            ),
            None
        );
    }

    #[test]
    fn pool_plan_apply_route_requires_an_exact_digest() {
        let plan_id = "epp_0123456789abcdef0123456789abcdef01234567";
        assert_eq!(
            parse_pool_plan_apply_path(&format!("/api/v1/executor-pool-plans/{plan_id}:apply")),
            Some(plan_id)
        );
        assert_eq!(
            parse_pool_plan_apply_path("/api/v1/executor-pool-plans/epp_0123456789abcdef:apply"),
            None
        );
    }

    #[test]
    fn artifact_route_requires_one_exact_digest() {
        let artifact_id = "art_0123456789abcdef0123456789abcdef01234567";
        assert_eq!(
            parse_artifact_path(&format!("/api/v1/artifacts/{artifact_id}")),
            Some(artifact_id)
        );
        assert_eq!(
            parse_artifact_path(&format!("/api/v1/artifacts/{artifact_id}/copies")),
            None
        );
    }

    #[test]
    fn retention_explain_route_is_exact_and_read_only() {
        let copy_id = "copy_0123456789abcdef0123456789abcdef01234567";
        assert_eq!(
            parse_retention_explain_path(&format!(
                "/api/v1/retention/artifact-copies/{copy_id}:explain"
            )),
            Some(copy_id)
        );
        assert_eq!(
            parse_retention_explain_path(&format!(
                "/api/v1/retention/artifact-copies/{copy_id}:delete"
            )),
            None
        );
    }

    #[test]
    fn catalog_stage_route_requires_a_safe_catalog_identifier() {
        assert_eq!(
            parse_catalog_stage_path("/api/v1/catalogs/runtime-catalog/versions:stage"),
            Some("runtime-catalog")
        );
        assert_eq!(
            parse_catalog_raw_transfer_repair_path(
                "/api/v1/catalogs/runtime-catalog/raw-transfer-repairs"
            ),
            Some("runtime-catalog")
        );
        assert_eq!(
            parse_catalog_stage_path("/api/v1/catalogs/1runtime/versions:stage"),
            None
        );
        assert_eq!(
            parse_catalog_stage_path("/api/v1/catalogs/runtime/versions:commit"),
            None
        );
        assert_eq!(
            parse_catalog_commit_path("/api/v1/catalogs/runtime-catalog/versions:commit"),
            Some("runtime-catalog")
        );
        assert_eq!(
            parse_catalog_commit_path("/api/v1/catalogs/runtime/versions:stage"),
            None
        );
        assert_eq!(
            parse_catalog_consumer_path(
                "/api/v1/catalogs/runtime-catalog/consumers/hawk:sync-plan"
            ),
            Some((
                "runtime-catalog".to_owned(),
                "hawk".to_owned(),
                CatalogConsumerAction::SyncPlan
            ))
        );
        assert_eq!(
            parse_catalog_consumer_path(
                "/api/v1/catalogs/runtime-catalog/consumers/hawk/path:accept"
            ),
            None
        );
    }

    #[test]
    fn telemetry_routes_are_exact() {
        assert_eq!(
            parse_telemetry_route("/api/v1/telemetry/receipts"),
            Some(TelemetryRoute::Receipts)
        );
        assert_eq!(
            parse_telemetry_route("/api/v1/telemetry/receipts/more"),
            None
        );
    }

    #[test]
    fn backup_source_authority_route_is_exact_and_executor_scoped() {
        assert_eq!(
            parse_backup_source_authority_path(
                "/api/v1/executors/hawk/backup-source-authorities:report"
            ),
            Some("hawk")
        );
        assert_eq!(
            parse_backup_source_authority_path(
                "/api/v1/executors/hawk/backup-source-authorities:report/more"
            ),
            None
        );
    }

    #[test]
    fn backup_destination_routes_are_exact_and_scoped() {
        assert_eq!(
            parse_backup_destination_observation_path(
                "/api/v1/executors/hawk/backup-destinations:observe"
            ),
            Some("hawk")
        );
        assert_eq!(
            parse_backup_destination_credential_path(
                "/api/v1/backup-destinations/aliyun-primary:credential-health"
            ),
            Some("aliyun-primary")
        );
        assert_eq!(
            parse_backup_destination_credential_path(
                "/api/v1/backup-destinations/aliyun-primary:credential-health/more"
            ),
            None
        );
    }

    #[test]
    fn dataset_policy_routes_are_exact_and_bounded() {
        assert_eq!(
            parse_dataset_policy_preset_route("/api/v1/dataset-policy-presets/gold-v1/revisions"),
            Some(DatasetPolicyPresetRoute::PublishRevision {
                preset_id: "gold-v1".into()
            })
        );
        assert_eq!(
            parse_dataset_policy_preset_route("/api/v1/dataset-policy-presets/gold-v1/revisions/2"),
            Some(DatasetPolicyPresetRoute::GetRevision {
                preset_id: "gold-v1".into(),
                revision: 2
            })
        );
        assert_eq!(
            parse_dataset_policy_preset_route("/api/v1/dataset-policy-presets/gold-v1/revisions/0"),
            None
        );
        assert_eq!(
            parse_dataset_policy_preset_route("/api/v1/dataset-policy-presets/../revisions"),
            None
        );
        assert_eq!(
            parse_dataset_policy_route("/api/v1/datasets/hyperliquid-main/policy:activate"),
            Some(DatasetPolicyRoute::Activate {
                dataset_id: "hyperliquid-main".into()
            })
        );
        assert_eq!(
            parse_dataset_policy_route("/api/v1/datasets/hyperliquid-main/policy/active"),
            Some(DatasetPolicyRoute::GetActive {
                dataset_id: "hyperliquid-main".into()
            })
        );
        assert_eq!(
            parse_dataset_policy_route("/api/v1/datasets/hyperliquid-main/policy/activations"),
            Some(DatasetPolicyRoute::ListActivations {
                dataset_id: "hyperliquid-main".into()
            })
        );
        assert_eq!(
            parse_dataset_policy_route("/api/v1/datasets/../policy/active"),
            None
        );
        assert_eq!(
            parse_dataset_policy_route("/api/v1/datasets/hl/policy/active/extra"),
            None
        );
        assert_eq!(
            parse_dataset_policy_route("/api/v1/datasets/hyperliquid-main/policy/tunables"),
            Some(DatasetPolicyRoute::UpdateTunables {
                dataset_id: "hyperliquid-main".into()
            })
        );
        assert_eq!(
            parse_dataset_policy_approval_path("/api/v1/datasets/hyperliquid-main/policy:approve"),
            Some("hyperliquid-main")
        );
        assert_eq!(
            parse_dataset_policy_route("/api/v1/datasets/hyperliquid-main/policy:approve"),
            None
        );
    }

    #[test]
    fn topology_sink_and_legacy_adoption_routes_are_exact() {
        assert_eq!(
            parse_topology_spec_route("/api/v1/topology-specs/fleet-topo-v1/revisions"),
            Some(TopologySpecRoute::PublishRevision {
                spec_id: "fleet-topo-v1".into()
            })
        );
        assert_eq!(
            parse_topology_spec_route("/api/v1/topology-specs/fleet-topo-v1/revisions/1"),
            Some(TopologySpecRoute::GetRevision {
                spec_id: "fleet-topo-v1".into(),
                revision: 1
            })
        );
        assert_eq!(
            parse_topology_spec_route("/api/v1/topology-specs/fleet-topo-v1/revisions/0"),
            None
        );
        assert_eq!(
            parse_v2_archive_sink_observe_path(
                "/api/v1/executors/hawk/v2-archive-sinks/gdrive-main:observe"
            ),
            Some(("hawk", "gdrive-main"))
        );
        assert_eq!(
            parse_v2_archive_sink_observe_path(
                "/api/v1/executors/hawk/v2-archive-sinks/..:observe"
            ),
            None
        );
        assert_eq!(
            parse_v2_archive_sink_activate_path("/api/v1/v2-archive-sinks/gdrive-main:activate"),
            Some("gdrive-main")
        );
        assert_eq!(
            parse_v2_archive_sink_activate_path("/api/v1/v2-archive-sinks/../x:activate"),
            None
        );
        assert_eq!(
            parse_dataset_policy_route("/api/v1/datasets/hyperliquid-main/policy:preview"),
            Some(DatasetPolicyRoute::Preview {
                dataset_id: "hyperliquid-main".into()
            })
        );
        assert_eq!(
            parse_dataset_legacy_identity_adopt_path(
                "/api/v1/datasets/hyperliquid-main/legacy-identity:adopt"
            ),
            Some("hyperliquid-main")
        );
        assert_eq!(
            parse_v2_credential_health_observe_path(
                "/api/v1/executors/hawk/credential-health/grant:gdrive:1:observe"
            ),
            Some(("hawk", "grant:gdrive:1"))
        );
        assert_eq!(
            parse_v2_credential_health_observe_path(
                "/api/v1/executors/hawk/credential-health/..:observe"
            ),
            None
        );
        assert_eq!(
            parse_v2_hold_release_path("/api/v1/v2-holds/syshold_cred_01:release"),
            Some("syshold_cred_01")
        );
        assert_eq!(
            parse_v2_hold_release_path("/api/v1/v2-holds/../x:release"),
            None
        );
    }

    #[test]
    fn parses_canary_generation_status_route_strictly() {
        assert_eq!(
            parse_cf_data_plane_operator_route(
                "/api/v1/v2-cf-data-plane/generations/canary-v2-google-001/1/status"
            ),
            Some(CfDataPlaneOperatorRoute::CanaryGenerationStatus {
                dataset_id: "canary-v2-google-001",
                generation_seq: 1
            })
        );
        for invalid in [
            "/api/v1/v2-cf-data-plane/generations/canary-v2-google-001/01/status",
            "/api/v1/v2-cf-data-plane/generations/canary-v2-google-001/0/status",
            "/api/v1/v2-cf-data-plane/generations/canary-v2-google-001/1/status/extra",
        ] {
            assert_eq!(parse_cf_data_plane_operator_route(invalid), None);
        }
    }

    #[test]
    fn parses_cf_data_plane_executor_and_operator_routes_strictly() {
        assert_eq!(
            parse_executor_cf_staging_route("/api/v1/executors/hawk:eu-1/v2-write-attempts"),
            Some(ExecutorCfStagingRoute::CreateAttempt {
                executor_id: "hawk:eu-1"
            })
        );
        assert_eq!(
            parse_executor_cf_staging_route(
                "/api/v1/executors/hawk/v2-write-attempts/att-01_a.1:presign"
            ),
            Some(ExecutorCfStagingRoute::PresignAttempt {
                executor_id: "hawk",
                attempt_id: "att-01_a.1"
            })
        );
        assert_eq!(
            parse_executor_cf_staging_route(
                "/api/v1/executors/hawk/v2-write-attempts/att-01:complete-upload"
            ),
            Some(ExecutorCfStagingRoute::CompleteUpload {
                executor_id: "hawk",
                attempt_id: "att-01"
            })
        );
        assert_eq!(
            parse_executor_cf_staging_route(
                "/api/v1/executors/hawk/v2-write-attempts/att-01:abandon"
            ),
            Some(ExecutorCfStagingRoute::AbandonAttempt {
                executor_id: "hawk",
                attempt_id: "att-01"
            })
        );
        assert_eq!(
            parse_executor_cf_staging_route("/api/v1/executors/hawk/v2-write-attempts/..:presign"),
            None
        );
        assert_eq!(
            parse_executor_cf_staging_route(
                "/api/v1/executors/hawk/v2-write-attempts/bad:colon:presign"
            ),
            None
        );

        assert_eq!(
            parse_cf_data_plane_operator_route("/api/v1/v2-cf-data-plane/attempts"),
            Some(CfDataPlaneOperatorRoute::AttemptsCollection)
        );
        assert_eq!(
            parse_cf_data_plane_operator_route("/api/v1/v2-cf-data-plane/attempts/att-1"),
            Some(CfDataPlaneOperatorRoute::AttemptResource {
                attempt_id: "att-1"
            })
        );
        assert_eq!(
            parse_cf_data_plane_operator_route("/api/v1/v2-cf-data-plane/attempts/att-1:publish"),
            Some(CfDataPlaneOperatorRoute::PublishAttempt {
                attempt_id: "att-1"
            })
        );
        assert_eq!(
            parse_cf_data_plane_operator_route(
                "/api/v1/v2-cf-data-plane/attempt-pins/pin:gen:1:release"
            ),
            Some(CfDataPlaneOperatorRoute::ReleaseAttemptPin {
                pin_id: "pin:gen:1"
            })
        );
        assert_eq!(
            parse_cf_data_plane_operator_route(
                "/api/v1/v2-cf-data-plane/gc-sweeps/dec:1:confirm-absent"
            ),
            Some(CfDataPlaneOperatorRoute::ConfirmGcSweepAbsent {
                decision_id: "dec:1"
            })
        );
        assert_eq!(
            parse_cf_data_plane_operator_route(
                "/api/v1/v2-cf-data-plane/refresh-interlocks/ref:aliyun:1:transition"
            ),
            Some(CfDataPlaneOperatorRoute::TransitionRefreshInterlock {
                refresh_op_id: "ref:aliyun:1"
            })
        );
        assert_eq!(
            parse_cf_data_plane_operator_route(
                "/api/v1/v2-cf-data-plane/cost-perf-rollups:evaluate"
            ),
            Some(CfDataPlaneOperatorRoute::EvaluateCostPerfRollup)
        );
        assert_eq!(
            parse_cf_data_plane_operator_route("/api/v1/v2-cf-data-plane/attempts/.."),
            None
        );
        assert_eq!(
            parse_cf_data_plane_operator_route("/api/v1/v2-cf-data-plane/unknown"),
            None
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "comprehensive bearer syntax, normalized collision, and rotated previous-fingerprint test matrix"
    )]
    fn privileged_secrets_fail_closed_when_colliding_with_tuner_token() {
        let op = "operator_token_at_least_32_bytes_long_0001";
        let tuner = "tuner_secret_at_least_32_bytes_long_000001";
        let prev_tuner = "prev_tuner_secret_at_least_32_bytes_000001";
        let prev_fp = carrack_cf_data_plane::auth::tuner_token_fingerprint_hex(prev_tuner);
        let op_fp = carrack_cf_data_plane::auth::tuner_token_fingerprint_hex(op);
        assert!(validate_privileged_secret_no_tuner_collision(op, None));
        assert!(validate_privileged_secret_no_tuner_collision(
            op,
            Some(tuner)
        ));
        assert!(!validate_privileged_secret_no_tuner_collision(op, Some(op)));
        assert!(!validate_privileged_secret_no_tuner_collision(
            "short",
            Some(tuner)
        ));

        // R6-H1: Tuner auth fails closed whenever CONTROL_API_TOKEN is missing/unusable
        // or TUNER_API_TOKEN_PREVIOUS_SHA256_HEX is present but blank/malformed/colliding.
        assert!(validate_tuner_agent_auth_config(tuner, Some(op), None, &[]));
        assert!(validate_tuner_agent_auth_config(
            tuner,
            Some(op),
            Some(&prev_fp),
            &[]
        ));
        assert!(!validate_tuner_agent_auth_config(
            tuner,
            Some(op),
            Some(""),
            &[]
        ));
        assert!(!validate_tuner_agent_auth_config(
            tuner,
            Some(op),
            Some("   "),
            &[]
        ));
        assert!(!validate_tuner_agent_auth_config(
            tuner,
            Some(op),
            Some("not-hex"),
            &[]
        ));
        assert!(!validate_tuner_agent_auth_config(
            tuner,
            Some(op),
            Some(&op_fp),
            &[]
        ));
        assert!(!validate_tuner_agent_auth_config(tuner, None, None, &[]));
        assert!(!validate_tuner_agent_auth_config(
            tuner,
            Some("short"),
            None,
            &[]
        ));

        // R7-H4: Unusable operator secrets containing newlines, CR, whitespace, or NUL
        // cannot be sent in HTTP Authorization headers and MUST fail closed for BOTH
        // operator auth and autonomous tuner auth!
        for bad_op in [
            format!("{op}\n"),
            format!("{op}\r"),
            format!(" {op}"),
            format!("{op} "),
            format!("{op} extra"),
            format!("{op}\0"),
        ] {
            assert!(
                !validate_privileged_secret_no_tuner_collision(&bad_op, Some(tuner)),
                "malformed operator secret must fail privileged check: {bad_op:?}"
            );
            assert!(
                !validate_tuner_agent_auth_config(tuner, Some(&bad_op), None, &[]),
                "malformed operator secret must fail tuner check: {bad_op:?}"
            );
        }
        // R8-H1: A malformed tuner token carrying operator token + trailing newline/CR/spaces
        // MUST fail closed on the privileged auth path too!
        for colliding_tuner in [
            format!("{op}\n"),
            format!("{op}\r\n"),
            format!(" {op} "),
            format!("{op}\0"),
        ] {
            assert!(
                !validate_privileged_secret_no_tuner_collision(op, Some(&colliding_tuner)),
                "malformed tuner colliding with operator after trim must fail privileged auth: {colliding_tuner:?}"
            );
            assert!(
                !validate_tuner_agent_auth_config(&colliding_tuner, Some(op), None, &[]),
                "malformed tuner colliding with operator must fail tuner auth: {colliding_tuner:?}"
            );
            // R9-H3: Even after rotating TUNER_API_TOKEN away, a previous fingerprint derived
            // from a malformed tuner secret containing `op` MUST still reject `op`!
            let rotated_malformed_fp =
                carrack_cf_data_plane::auth::tuner_token_fingerprint_hex(&colliding_tuner);
            assert!(
                !validate_privileged_secret_no_tuner_or_previous_collision(
                    op,
                    Some(tuner),
                    Some(&rotated_malformed_fp),
                ),
                "rotated previous fingerprint from malformed colliding tuner must fail privileged auth: {colliding_tuner:?}"
            );
            assert!(
                !validate_tuner_agent_auth_config(
                    tuner,
                    Some(op),
                    Some(&rotated_malformed_fp),
                    &[],
                ),
                "rotated previous fingerprint from malformed colliding tuner must fail tuner auth: {colliding_tuner:?}"
            );
        }
        // R10-H3: Un-regenerated legacy bare 64-hex previous fingerprints MUST fail closed on Control!
        let legacy_bare_prev = "a".repeat(64);
        assert!(!validate_privileged_secret_no_tuner_or_previous_collision(
            op,
            Some(tuner),
            Some(&legacy_bare_prev),
        ));
        assert!(!validate_tuner_agent_auth_config(
            tuner,
            Some(op),
            Some(&legacy_bare_prev),
            &[],
        ));
        assert!(
            !Tier1TuningRoute::SetWorkerCapabilities.allows_tuner_token(),
            "capability toggle route must be operator-only"
        );
        assert_eq!(
            parse_tier1_tuning_route("/api/v1/tuning:set-worker-capabilities"),
            Some(Tier1TuningRoute::SetWorkerCapabilities)
        );
        assert!(
            !Tier1TuningRoute::ResetBaseline.allows_tuner_token(),
            "reset-baseline route must be operator-only"
        );
        assert_eq!(
            parse_tier1_tuning_route("/api/v1/tuning:reset-baseline"),
            Some(Tier1TuningRoute::ResetBaseline)
        );
    }
}
