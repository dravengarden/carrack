//! Exact-target Lightsail retirement execution from an approved control dispatch.

use std::{
    fs,
    path::Path,
    process::{Command, Output},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context as _, Result, bail};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest as _, Sha256};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClaimResponse {
    retirement_plan: RetirementPlan,
    retirement_dispatch: RetirementDispatch,
}

#[derive(Deserialize)]
struct RetirementPlan {
    #[serde(rename = "retirement_plan_id")]
    plan_id: String,
    provider_id: String,
    provider_resource_identity: String,
    operation_digest_hex: String,
    state: String,
}

#[derive(Deserialize)]
struct RetirementDispatch {
    dispatch_id: String,
    operation_digest_hex: String,
    claimed_by: String,
    lease_expires_at_ms: u64,
    state: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryClaimResponse {
    retirement_recovery_plan: RecoveryPlan,
    retirement_recovery_dispatch: RecoveryDispatch,
    retirement_target: RecoveryTarget,
    provider_credentials_included: bool,
}

#[derive(Deserialize)]
struct RecoveryPlan {
    #[serde(rename = "recovery_plan_id")]
    plan_id: String,
    retirement_plan_id: String,
    recovery_action: String,
    recovery_digest_hex: String,
    state: String,
}

#[derive(Deserialize)]
struct RecoveryDispatch {
    dispatch_id: String,
    recovery_digest_hex: String,
    claimed_by: String,
    lease_expires_at_ms: u64,
    state: String,
}

#[derive(Deserialize)]
struct RecoveryTarget {
    retirement_plan_id: String,
    provider_id: String,
    provider_resource_identity: String,
    operation_digest_hex: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InstanceResponse {
    instance: Instance,
}

#[derive(Deserialize)]
struct Instance {
    arn: String,
    name: String,
}

#[derive(Clone, Copy)]
pub struct ExecuteArguments<'a> {
    pub dispatch_file: &'a Path,
    pub aws_profile: &'a str,
    /// Carrack checkout records directory (machines/instances) whose record
    /// for the retired instance is flipped to `retired`; skipped when absent.
    pub machines_dir: Option<&'a Path>,
}

pub struct RetirementResult {
    pub retirement_plan_id: String,
    pub dispatch_id: String,
    pub operation_digest_hex: String,
    pub outcome: &'static str,
    pub provider_resource_identity: String,
    pub provider_request_id: Option<String>,
}

pub struct RetirementInventory {
    pub retirement_plan_id: String,
    pub observation_id: String,
    pub operation_digest_hex: String,
    pub provider_resource_identity: String,
    pub instance_absent: bool,
    pub remaining_disks: Vec<String>,
    pub remaining_snapshots: Vec<String>,
    pub remaining_static_ips: Vec<String>,
    pub remaining_add_ons: Vec<String>,
    pub observed_at_ms: u64,
}

pub struct RecoveryResult {
    pub recovery_plan_id: String,
    pub dispatch_id: String,
    pub recovery_digest_hex: String,
    pub outcome: &'static str,
    pub provider_resource_identity: String,
    pub evidence_observation_id: Option<String>,
    pub provider_request_id: Option<String>,
}

pub struct RecoveryObservation {
    pub result: RecoveryResult,
    pub inventory: RetirementInventory,
}

fn now_ms() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock precedes Unix epoch")?
        .as_millis()
        .try_into()
        .context("current time exceeds u64")
}

fn resource_parts(identity: &str) -> Result<(&str, &str, &str)> {
    let rest = identity
        .strip_prefix("aws:lightsail:")
        .context("retirement target is not an AWS Lightsail identity")?;
    let (account, rest) = rest
        .split_once(':')
        .context("retirement target has no account")?;
    let (region, instance) = rest
        .split_once(":instance/")
        .context("retirement target has no exact instance")?;
    if account.len() != 12
        || !account.bytes().all(|byte| byte.is_ascii_digit())
        || region.is_empty()
        || !(1..=255).contains(&instance.len())
        || !instance
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        bail!("retirement target identity is invalid");
    }
    Ok((account, region, instance))
}

fn validate_claim(claim: &ClaimResponse, now_ms: u64) -> Result<()> {
    if claim.retirement_plan.provider_id != "aws-lightsail"
        || claim.retirement_plan.state != "dispatched"
        || claim.retirement_dispatch.state != "claimed"
        || claim.retirement_dispatch.claimed_by != "hawk"
        || claim.retirement_dispatch.operation_digest_hex
            != claim.retirement_plan.operation_digest_hex
        || claim.retirement_dispatch.lease_expires_at_ms <= now_ms
        || !claim.retirement_plan.plan_id.starts_with("retire_")
        || !claim
            .retirement_dispatch
            .dispatch_id
            .starts_with("retire_dispatch_")
    {
        bail!("retirement dispatch is not executable");
    }
    resource_parts(&claim.retirement_plan.provider_resource_identity)?;
    Ok(())
}

fn validate_recovery_claim(
    claim: &RecoveryClaimResponse,
    expected_action: &str,
    observed_now_ms: u64,
) -> Result<()> {
    if claim.provider_credentials_included
        || claim.retirement_recovery_plan.recovery_action != expected_action
        || claim.retirement_recovery_plan.state != "dispatched"
        || claim.retirement_recovery_dispatch.state != "claimed"
        || claim.retirement_recovery_dispatch.claimed_by != "hawk"
        || claim.retirement_recovery_dispatch.recovery_digest_hex
            != claim.retirement_recovery_plan.recovery_digest_hex
        || claim.retirement_recovery_dispatch.lease_expires_at_ms <= observed_now_ms
        || claim.retirement_target.retirement_plan_id
            != claim.retirement_recovery_plan.retirement_plan_id
        || claim.retirement_target.provider_id != "aws-lightsail"
        || !claim
            .retirement_recovery_plan
            .plan_id
            .starts_with("retire_recovery_")
        || !claim
            .retirement_recovery_dispatch
            .dispatch_id
            .starts_with("retire_recovery_dispatch_")
    {
        bail!("retirement recovery dispatch is not executable");
    }
    resource_parts(&claim.retirement_target.provider_resource_identity)?;
    Ok(())
}

fn aws_output(profile: &str, region: &str, arguments: &[&str]) -> Result<Output> {
    let mut command = Command::new("timeout");
    command.args(["30s", "aws", "--no-cli-pager", "--profile", profile]);
    command.args(["--region", region]);
    command.args(arguments);
    command.output().context("run bounded AWS CLI")
}

fn response_request_id(stdout: &[u8]) -> Option<String> {
    let value = serde_json::from_slice::<Value>(stdout).ok()?;
    value
        .get("operations")?
        .as_array()?
        .first()?
        .get("id")?
        .as_str()
        .map(str::to_owned)
}

fn execute_with<F>(
    arguments: ExecuteArguments<'_>,
    observed_now_ms: u64,
    mut run: F,
) -> Result<RetirementResult>
where
    F: FnMut(&str, &str, &[&str]) -> Result<Output>,
{
    let bytes = fs::read(arguments.dispatch_file).context("read retirement dispatch")?;
    let claim = serde_json::from_slice::<ClaimResponse>(&bytes)
        .context("decode strict retirement dispatch")?;
    validate_claim(&claim, observed_now_ms)?;
    let (account, region, instance_name) =
        resource_parts(&claim.retirement_plan.provider_resource_identity)?;
    if let Some(dir) = arguments.machines_dir {
        crate::machine_records::MachineInstanceRecord::load(dir, instance_name).with_context(
            || format!("verify local machine record for {instance_name} before provider mutation"),
        )?;
    }
    let get = run(
        arguments.aws_profile,
        region,
        &[
            "lightsail",
            "get-instance",
            "--instance-name",
            instance_name,
            "--output",
            "json",
        ],
    )?;
    let missing =
        !get.status.success() && String::from_utf8_lossy(&get.stderr).contains("NotFoundException");
    if !get.status.success() && !missing {
        bail!("AWS could not observe the exact retirement target");
    }
    let (outcome, provider_request_id) = if missing {
        ("already_absent", None)
    } else {
        let observed = serde_json::from_slice::<InstanceResponse>(&get.stdout)
            .context("decode Lightsail instance observation")?
            .instance;
        let arn_prefix = format!("arn:aws:lightsail:{region}:{account}:Instance/");
        if observed.name != instance_name || !observed.arn.starts_with(&arn_prefix) {
            bail!("observed Lightsail instance differs from retirement target");
        }
        if now_ms()? >= claim.retirement_dispatch.lease_expires_at_ms {
            bail!("retirement dispatch expired before provider mutation");
        }
        let deleted = run(
            arguments.aws_profile,
            region,
            &[
                "lightsail",
                "delete-instance",
                "--instance-name",
                instance_name,
                "--force-delete-add-ons",
                "--output",
                "json",
            ],
        )?;
        if !deleted.status.success() {
            bail!("AWS rejected the exact retirement target");
        }
        ("deleted", response_request_id(&deleted.stdout))
    };
    if let Some(dir) = arguments.machines_dir {
        crate::machine_records::MachineInstanceRecord::set_state(
            dir,
            instance_name,
            crate::machine_records::RecordState::Retired,
        )
        .with_context(|| format!("mark retired instance {instance_name}"))?;
    }
    Ok(RetirementResult {
        retirement_plan_id: claim.retirement_plan.plan_id,
        dispatch_id: claim.retirement_dispatch.dispatch_id,
        operation_digest_hex: claim.retirement_plan.operation_digest_hex,
        outcome,
        provider_resource_identity: claim.retirement_plan.provider_resource_identity,
        provider_request_id,
    })
}

pub fn execute(arguments: ExecuteArguments<'_>) -> Result<RetirementResult> {
    execute_with(arguments, now_ms()?, aws_output)
}

fn execute_recovery_with<F>(
    arguments: ExecuteArguments<'_>,
    observed_now_ms: u64,
    mut run: F,
) -> Result<RecoveryResult>
where
    F: FnMut(&str, &str, &[&str]) -> Result<Output>,
{
    let bytes = fs::read(arguments.dispatch_file).context("read retirement recovery dispatch")?;
    let claim = serde_json::from_slice::<RecoveryClaimResponse>(&bytes)
        .context("decode strict retirement recovery dispatch")?;
    validate_recovery_claim(&claim, "retry_delete", observed_now_ms)?;
    let (account, region, instance_name) =
        resource_parts(&claim.retirement_target.provider_resource_identity)?;
    let get = run(
        arguments.aws_profile,
        region,
        &[
            "lightsail",
            "get-instance",
            "--instance-name",
            instance_name,
            "--output",
            "json",
        ],
    )?;
    let missing =
        !get.status.success() && String::from_utf8_lossy(&get.stderr).contains("NotFoundException");
    if !get.status.success() && !missing {
        bail!("AWS could not observe the exact retirement recovery target");
    }
    let (outcome, provider_request_id) = if missing {
        ("already_absent", None)
    } else {
        let observed = serde_json::from_slice::<InstanceResponse>(&get.stdout)
            .context("decode Lightsail recovery instance observation")?
            .instance;
        let arn_prefix = format!("arn:aws:lightsail:{region}:{account}:Instance/");
        if observed.name != instance_name || !observed.arn.starts_with(&arn_prefix) {
            bail!("observed Lightsail instance differs from recovery target");
        }
        if now_ms()? >= claim.retirement_recovery_dispatch.lease_expires_at_ms {
            bail!("retirement recovery dispatch expired before provider mutation");
        }
        let deleted = run(
            arguments.aws_profile,
            region,
            &[
                "lightsail",
                "delete-instance",
                "--instance-name",
                instance_name,
                "--force-delete-add-ons",
                "--output",
                "json",
            ],
        )?;
        if !deleted.status.success() {
            bail!("AWS rejected the exact retirement recovery target");
        }
        ("deleted", response_request_id(&deleted.stdout))
    };
    Ok(RecoveryResult {
        recovery_plan_id: claim.retirement_recovery_plan.plan_id,
        dispatch_id: claim.retirement_recovery_dispatch.dispatch_id,
        recovery_digest_hex: claim.retirement_recovery_plan.recovery_digest_hex,
        outcome,
        provider_resource_identity: claim.retirement_target.provider_resource_identity,
        evidence_observation_id: None,
        provider_request_id,
    })
}

pub fn execute_recovery(arguments: ExecuteArguments<'_>) -> Result<RecoveryResult> {
    execute_recovery_with(arguments, now_ms()?, aws_output)
}

fn named_matches(value: &Value, relation: &str, target: &str) -> Vec<String> {
    let mut names = value
        .as_array()
        .into_iter()
        .flatten()
        .filter(|item| item.get(relation).and_then(Value::as_str) == Some(target))
        .filter_map(|item| item.get("name").and_then(Value::as_str).map(str::to_owned))
        .collect::<Vec<_>>();
    names.sort();
    names.dedup();
    names
}

fn list_from_output(output: &Output, field: &str) -> Result<Value> {
    if !output.status.success() {
        bail!("AWS could not complete independent Lightsail inventory");
    }
    let value = serde_json::from_slice::<Value>(&output.stdout)
        .context("decode Lightsail inventory response")?;
    value
        .get(field)
        .cloned()
        .context("Lightsail inventory response omitted its collection")
}

fn inventory_with<F>(
    aws_profile: &str,
    retirement_plan_id: String,
    operation_digest_hex: String,
    provider_resource_identity: String,
    observed_at_ms: u64,
    mut run: F,
) -> Result<RetirementInventory>
where
    F: FnMut(&str, &str, &[&str]) -> Result<Output>,
{
    let (_, region, instance_name) = resource_parts(&provider_resource_identity)?;
    let region = region.to_owned();
    let instance_name = instance_name.to_owned();
    let get = run(
        aws_profile,
        &region,
        &[
            "lightsail",
            "get-instance",
            "--instance-name",
            &instance_name,
            "--output",
            "json",
        ],
    )?;
    let instance_absent =
        !get.status.success() && String::from_utf8_lossy(&get.stderr).contains("NotFoundException");
    if !get.status.success() && !instance_absent {
        bail!("AWS could not observe the exact retirement target");
    }
    let remaining_add_ons = if instance_absent {
        Vec::new()
    } else {
        let instance = serde_json::from_slice::<Value>(&get.stdout)
            .context("decode Lightsail instance inventory")?
            .get("instance")
            .cloned()
            .context("Lightsail instance inventory is absent")?;
        if instance.get("name").and_then(Value::as_str) != Some(instance_name.as_str()) {
            bail!("observed Lightsail instance differs from inventory target");
        }
        let mut add_ons = instance
            .get("addOns")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|item| item.get("name").and_then(Value::as_str).map(str::to_owned))
            .collect::<Vec<_>>();
        add_ons.sort();
        add_ons.dedup();
        add_ons
    };
    let disks = list_from_output(
        &run(
            aws_profile,
            &region,
            &["lightsail", "get-disks", "--output", "json"],
        )?,
        "disks",
    )?;
    let snapshots = list_from_output(
        &run(
            aws_profile,
            &region,
            &["lightsail", "get-instance-snapshots", "--output", "json"],
        )?,
        "instanceSnapshots",
    )?;
    let static_ips = list_from_output(
        &run(
            aws_profile,
            &region,
            &["lightsail", "get-static-ips", "--output", "json"],
        )?,
        "staticIps",
    )?;
    Ok(RetirementInventory {
        retirement_plan_id,
        observation_id: format!(
            "retire_inventory_{}",
            &hex::encode(Sha256::digest(format!(
                "{operation_digest_hex}:{provider_resource_identity}:{observed_at_ms}"
            )))[..40]
        ),
        operation_digest_hex,
        provider_resource_identity,
        instance_absent,
        remaining_disks: named_matches(&disks, "attachedTo", &instance_name),
        remaining_snapshots: named_matches(&snapshots, "fromInstanceName", &instance_name),
        remaining_static_ips: named_matches(&static_ips, "attachedTo", &instance_name),
        remaining_add_ons,
        observed_at_ms,
    })
}

fn reconcile_with<F>(
    arguments: ExecuteArguments<'_>,
    observed_at_ms: u64,
    run: F,
) -> Result<RetirementInventory>
where
    F: FnMut(&str, &str, &[&str]) -> Result<Output>,
{
    let bytes = fs::read(arguments.dispatch_file).context("read retirement dispatch")?;
    let claim = serde_json::from_slice::<ClaimResponse>(&bytes)
        .context("decode strict retirement dispatch")?;
    if claim.retirement_plan.provider_id != "aws-lightsail"
        || claim.retirement_plan.state != "dispatched"
        || claim.retirement_dispatch.claimed_by != "hawk"
        || claim.retirement_dispatch.operation_digest_hex
            != claim.retirement_plan.operation_digest_hex
    {
        bail!("retirement dispatch cannot identify an inventory target");
    }
    inventory_with(
        arguments.aws_profile,
        claim.retirement_plan.plan_id,
        claim.retirement_plan.operation_digest_hex,
        claim.retirement_plan.provider_resource_identity,
        observed_at_ms,
        run,
    )
}

pub fn reconcile(arguments: ExecuteArguments<'_>) -> Result<RetirementInventory> {
    reconcile_with(arguments, now_ms()?, aws_output)
}

fn reconcile_recovery_with<F>(
    arguments: ExecuteArguments<'_>,
    observed_at_ms: u64,
    mut run: F,
) -> Result<RecoveryObservation>
where
    F: FnMut(&str, &str, &[&str]) -> Result<Output>,
{
    let bytes = fs::read(arguments.dispatch_file).context("read retirement recovery dispatch")?;
    let claim = serde_json::from_slice::<RecoveryClaimResponse>(&bytes)
        .context("decode strict retirement recovery dispatch")?;
    validate_recovery_claim(&claim, "reobserve_inventory", observed_at_ms)?;
    let inventory = inventory_with(
        arguments.aws_profile,
        claim.retirement_target.retirement_plan_id.clone(),
        claim.retirement_target.operation_digest_hex.clone(),
        claim.retirement_target.provider_resource_identity.clone(),
        observed_at_ms,
        |profile, region, args| run(profile, region, args),
    )?;
    Ok(RecoveryObservation {
        result: RecoveryResult {
            recovery_plan_id: claim.retirement_recovery_plan.plan_id,
            dispatch_id: claim.retirement_recovery_dispatch.dispatch_id,
            recovery_digest_hex: claim.retirement_recovery_plan.recovery_digest_hex,
            outcome: "observed",
            provider_resource_identity: claim.retirement_target.provider_resource_identity,
            evidence_observation_id: Some(inventory.observation_id.clone()),
            provider_request_id: None,
        },
        inventory,
    })
}

pub fn reconcile_recovery(arguments: ExecuteArguments<'_>) -> Result<RecoveryObservation> {
    reconcile_recovery_with(arguments, now_ms()?, aws_output)
}

#[cfg(test)]
mod tests {
    use std::{os::unix::process::ExitStatusExt as _, process::ExitStatus};

    use serde_json::json;
    use tempfile::NamedTempFile;

    use super::*;

    fn output(status: i32, stdout: &Value, stderr: &str) -> Output {
        Output {
            status: ExitStatus::from_raw(status),
            stdout: serde_json::to_vec(stdout).unwrap(),
            stderr: stderr.as_bytes().to_vec(),
        }
    }

    fn recovery_dispatch(action: &str) -> Value {
        json!({
            "retirement_recovery_plan": {
                "recovery_plan_id": format!("retire_recovery_{}", "1".repeat(40)),
                "retirement_plan_id": format!("retire_{}", "2".repeat(40)),
                "recovery_sequence": 1,
                "recovery_action": action,
                "prior_retirement_state": "failed",
                "evidence_observation_id": "retire_inventory_prior",
                "recovery_digest_hex": "3".repeat(64),
                "state": "dispatched",
                "expires_at_ms": 9_000_000_000_000_u64
            },
            "retirement_recovery_dispatch": {
                "dispatch_id": format!("retire_recovery_dispatch_{}", "4".repeat(40)),
                "recovery_digest_hex": "3".repeat(64),
                "claimed_by": "hawk",
                "lease_expires_at_ms": 9_000_000_000_000_u64,
                "state": "claimed"
            },
            "retirement_target": {
                "retirement_plan_id": format!("retire_{}", "2".repeat(40)),
                "provider_id": "aws-lightsail",
                "provider_resource_identity":
                    "aws:lightsail:123456789012:ap-northeast-1:instance/test",
                "operation_digest_hex": "5".repeat(64)
            },
            "provider_credentials_included": false
        })
    }

    #[test]
    fn exact_observation_precedes_exact_delete() {
        let file = NamedTempFile::new().unwrap();
        fs::write(
            file.path(),
            serde_json::to_vec(&json!({
                "retirement_plan": {
                    "retirement_plan_id": format!("retire_{}", "1".repeat(40)),
                    "executor_id": "executor",
                    "executor_generation": 1,
                    "revocation_id": format!("revoke_{}", "2".repeat(40)),
                    "provider_id": "aws-lightsail",
                    "provider_resource_identity":
                        "aws:lightsail:123456789012:ap-northeast-1:instance/test",
                    "operation_digest_hex": "3".repeat(64),
                    "state": "dispatched",
                    "expires_at_ms": 10_000
                },
                "retirement_dispatch": {
                    "dispatch_id": format!("retire_dispatch_{}", "4".repeat(40)),
                    "operation_digest_hex": "3".repeat(64),
                    "claimed_by": "hawk",
                    "lease_expires_at_ms": 9_000_000_000_000_u64,
                    "state": "claimed"
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let mut calls = Vec::new();
        let result = execute_with(
            ExecuteArguments {
                dispatch_file: file.path(),
                aws_profile: "test",
                machines_dir: None,
            },
            1,
            |_, region, arguments| {
                calls.push((region.to_owned(), arguments.iter().map(ToString::to_string).collect::<Vec<_>>()));
                if arguments[1] == "get-instance" {
                    Ok(output(0, &json!({"instance": {
                        "arn": "arn:aws:lightsail:ap-northeast-1:123456789012:Instance/abcdef12",
                        "name": "test"
                    }}), ""))
                } else {
                    Ok(output(0, &json!({"operations": [{"id": "request-1"}]}), ""))
                }
            },
        )
        .unwrap();
        assert_eq!(result.outcome, "deleted");
        assert_eq!(result.provider_request_id.as_deref(), Some("request-1"));
        assert_eq!(calls[0].1[1], "get-instance");
        assert_eq!(calls[1].1[1], "delete-instance");
        assert_eq!(calls[1].1[3], "test");
    }

    #[test]
    fn malformed_identity_fails_before_aws() {
        assert!(resource_parts("aws:lightsail:bad").is_err());
    }

    #[test]
    fn missing_machine_record_fails_before_aws_mutation() {
        let file = NamedTempFile::new().unwrap();
        fs::write(
            file.path(),
            serde_json::to_vec(&json!({
                "retirement_plan": {
                    "retirement_plan_id": format!("retire_{}", "1".repeat(40)),
                    "executor_id": "executor",
                    "executor_generation": 1,
                    "revocation_id": format!("revoke_{}", "2".repeat(40)),
                    "provider_id": "aws-lightsail",
                    "provider_resource_identity":
                        "aws:lightsail:123456789012:ap-northeast-1:instance/test",
                    "operation_digest_hex": "3".repeat(64),
                    "state": "dispatched",
                    "expires_at_ms": 10_000
                },
                "retirement_dispatch": {
                    "dispatch_id": format!("retire_dispatch_{}", "4".repeat(40)),
                    "operation_digest_hex": "3".repeat(64),
                    "claimed_by": "hawk",
                    "lease_expires_at_ms": 9_000_000_000_000_u64,
                    "state": "claimed"
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let empty_dir = tempfile::tempdir().unwrap();
        let mut called = false;
        let Err(error) = execute_with(
            ExecuteArguments {
                dispatch_file: file.path(),
                aws_profile: "test",
                machines_dir: Some(empty_dir.path()),
            },
            1,
            |_, _, _| {
                called = true;
                unreachable!()
            },
        ) else {
            panic!("expected missing machine record to fail before AWS mutation");
        };
        assert!(!called);
        assert!(error.to_string().contains("verify local machine record"));
    }

    #[test]
    fn recovery_retry_revalidates_exact_instance_before_delete() {
        let file = NamedTempFile::new().unwrap();
        fs::write(
            file.path(),
            serde_json::to_vec(&recovery_dispatch("retry_delete")).unwrap(),
        )
        .unwrap();
        let mut calls = Vec::new();
        let result = execute_recovery_with(
            ExecuteArguments {
                dispatch_file: file.path(),
                aws_profile: "test",
                machines_dir: None,
            },
            1,
            |_, _, arguments| {
                calls.push(arguments[1].to_owned());
                if arguments[1] == "get-instance" {
                    Ok(output(
                        0,
                        &json!({"instance": {
                            "arn": "arn:aws:lightsail:ap-northeast-1:123456789012:Instance/exact",
                            "name": "test"
                        }}),
                        "",
                    ))
                } else {
                    Ok(output(
                        0,
                        &json!({"operations": [{"id": "recovery-request"}]}),
                        "",
                    ))
                }
            },
        )
        .unwrap();
        assert_eq!(calls, ["get-instance", "delete-instance"]);
        assert_eq!(result.outcome, "deleted");
        assert_eq!(
            result.provider_request_id.as_deref(),
            Some("recovery-request")
        );
        assert!(result.evidence_observation_id.is_none());
    }

    #[test]
    fn recovery_reobservation_is_read_only_and_links_inventory() {
        let file = NamedTempFile::new().unwrap();
        fs::write(
            file.path(),
            serde_json::to_vec(&recovery_dispatch("reobserve_inventory")).unwrap(),
        )
        .unwrap();
        let mut calls = Vec::new();
        let observation = reconcile_recovery_with(
            ExecuteArguments {
                dispatch_file: file.path(),
                aws_profile: "test",
                machines_dir: None,
            },
            100,
            |_, _, arguments| {
                calls.push(arguments[1].to_owned());
                match arguments[1] {
                    "get-instance" => Ok(output(
                        1,
                        &json!({}),
                        "NotFoundException: instance does not exist",
                    )),
                    "get-disks" => Ok(output(0, &json!({"disks": []}), "")),
                    "get-instance-snapshots" => {
                        Ok(output(0, &json!({"instanceSnapshots": []}), ""))
                    }
                    "get-static-ips" => Ok(output(0, &json!({"staticIps": []}), "")),
                    _ => unreachable!(),
                }
            },
        )
        .unwrap();
        assert_eq!(
            calls,
            [
                "get-instance",
                "get-disks",
                "get-instance-snapshots",
                "get-static-ips"
            ]
        );
        assert!(!calls.iter().any(|call| call == "delete-instance"));
        assert_eq!(observation.result.outcome, "observed");
        assert_eq!(
            observation.result.evidence_observation_id.as_deref(),
            Some(observation.inventory.observation_id.as_str())
        );
    }

    #[test]
    fn recovery_rejects_wrong_action_or_embedded_credentials_before_aws() {
        let file = NamedTempFile::new().unwrap();
        let mut dispatch = recovery_dispatch("reobserve_inventory");
        dispatch["provider_credentials_included"] = Value::Bool(true);
        fs::write(file.path(), serde_json::to_vec(&dispatch).unwrap()).unwrap();
        let mut called = false;
        let result = execute_recovery_with(
            ExecuteArguments {
                dispatch_file: file.path(),
                aws_profile: "test",
                machines_dir: None,
            },
            1,
            |_, _, _| {
                called = true;
                unreachable!()
            },
        );
        assert!(result.is_err());
        assert!(!called);
    }

    #[test]
    fn independent_inventory_lists_exact_residuals() {
        let file = NamedTempFile::new().unwrap();
        fs::write(
            file.path(),
            serde_json::to_vec(&json!({
                "retirement_plan": {
                    "retirement_plan_id": format!("retire_{}", "1".repeat(40)),
                    "provider_id": "aws-lightsail",
                    "provider_resource_identity":
                        "aws:lightsail:123456789012:ap-northeast-1:instance/test",
                    "operation_digest_hex": "3".repeat(64),
                    "state": "dispatched"
                },
                "retirement_dispatch": {
                    "dispatch_id": format!("retire_dispatch_{}", "4".repeat(40)),
                    "operation_digest_hex": "3".repeat(64),
                    "claimed_by": "hawk",
                    "lease_expires_at_ms": 2,
                    "state": "claimed"
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let inventory = reconcile_with(
            ExecuteArguments {
                dispatch_file: file.path(),
                aws_profile: "test",
                machines_dir: None,
            },
            100,
            |_, _, arguments| match arguments[1] {
                "get-instance" => Ok(output(
                    1,
                    &json!({}),
                    "NotFoundException: instance does not exist",
                )),
                "get-disks" => Ok(output(
                    0,
                    &json!({"disks": [
                        {"name": "attached", "attachedTo": "test"},
                        {"name": "other", "attachedTo": "other"}
                    ]}),
                    "",
                )),
                "get-instance-snapshots" => Ok(output(0, &json!({"instanceSnapshots": []}), "")),
                "get-static-ips" => Ok(output(0, &json!({"staticIps": []}), "")),
                _ => unreachable!(),
            },
        )
        .unwrap();
        assert!(inventory.instance_absent);
        assert_eq!(inventory.remaining_disks, ["attached"]);
        assert!(inventory.remaining_snapshots.is_empty());
        assert!(inventory.remaining_static_ips.is_empty());
        assert!(inventory.remaining_add_ons.is_empty());
    }
}
