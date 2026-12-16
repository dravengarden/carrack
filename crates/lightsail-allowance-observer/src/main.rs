//! Low-cost Hawk daemon entry point for Lightsail allowance observations.

use anyhow::{Context as _, Result, bail, ensure};
use carrack_lightsail_allowance_observer::{
    MAX_SAME_POLL_RECONCILIATION_PASSES, ObservationReconciliationPlan, ObservePoolOutcome,
    ObservedPoolSubmission, ReconciliationLease, billing_month_is_current_or_settling,
    default_state_dir, inspect_ledger_reconciliation_needs, is_authoritative_observation_rejection,
    mark_observation_accepted, observe_or_reconcile_with_state_dir, pool_is_open,
    projection_supports_observation_reconcile, retire_rejected_pending_submission_for_response,
};
use clap::Parser;
use reqwest::{Client, Url};
use serde_json::{Value, json};
use std::fs::{read_to_string, symlink_metadata};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// S1: Upper bound for a `:reconcile-observations` POST, which runs while the
/// per-pool ledger lease is held.
const RECONCILE_REQUEST_TIMEOUT: Duration = Duration::from_mins(1);

#[derive(Debug, Parser)]
#[command(name = "carrack-lightsail-allowance-observer")]
struct Arguments {
    #[arg(long, required = true)]
    allowance_pool_id: Vec<String>,
    #[arg(long)]
    aws_profile: String,
    #[arg(long, env = "CARRACK_CONTROL_URL")]
    control_endpoint: Url,
    #[arg(long, env = "CARRACK_CONTROL_API_TOKEN_FILE")]
    control_api_token_file: PathBuf,
    /// Durable bucket-ledger state directory (defaults to systemd `STATE_DIRECTORY`,
    /// then `XDG_STATE_HOME` / `HOME` durable state dir).
    #[arg(long, env = "STATE_DIRECTORY")]
    state_dir: Option<PathBuf>,
    /// Exit successfully before AWS calls when the pool month is not current.
    #[arg(long)]
    if_current: bool,
}

fn private_token(path: &Path, systemd_managed: bool) -> Result<String> {
    let metadata =
        symlink_metadata(path).with_context(|| format!("inspect credential {}", path.display()))?;
    if !metadata.file_type().is_file() {
        bail!("control API token must be a regular file");
    }
    #[cfg(unix)]
    if !systemd_managed && metadata.permissions().mode() & 0o077 != 0 {
        bail!("control API token must not be accessible by group or others");
    }
    if metadata.len() > 4_096 {
        bail!("control API token exceeds the supported size");
    }
    let token =
        read_to_string(path).with_context(|| format!("read credential {}", path.display()))?;
    let token = token.trim_end_matches(['\r', '\n']).to_owned();
    if token.len() < 32 || token.contains(char::is_whitespace) {
        bail!("control API token has an invalid shape");
    }
    Ok(token)
}

fn path_is_systemd_credential(path: &Path, directory: &Path) -> bool {
    directory.starts_with("/run/credentials")
        && path.parent() == Some(directory)
        && path.file_name().is_some()
}

fn is_systemd_credential(path: &Path) -> bool {
    std::env::var_os("CREDENTIALS_DIRECTORY")
        .map(PathBuf::from)
        .is_some_and(|directory| path_is_systemd_credential(path, &directory))
}

async fn response_status_and_json(
    response: reqwest::Response,
) -> Result<(reqwest::StatusCode, Value)> {
    let status = response.status();
    let body = response.bytes().await.context("read control response")?;
    let value = serde_json::from_slice::<Value>(&body)
        .with_context(|| format!("decode control response with HTTP status {status}"))?;
    Ok((status, value))
}

async fn response_json(response: reqwest::Response) -> Result<Value> {
    let (status, value) = response_status_and_json(response).await?;
    if !status.is_success() {
        bail!("control plane returned HTTP {status}: {value}");
    }
    Ok(value)
}

fn resolve_state_dir(explicit: Option<PathBuf>) -> Result<PathBuf> {
    if let Some(dir) = explicit
        && !dir.as_os_str().is_empty()
    {
        return Ok(dir);
    }
    default_state_dir()
}

async fn execute_reconciliation_plan(
    arguments: &Arguments,
    state_dir: &Path,
    client: &Client,
    token: &str,
    pools: &Value,
    allowance_pool_id: &str,
    plan: &ObservationReconciliationPlan,
) -> Result<Value> {
    ensure!(
        projection_supports_observation_reconcile(pools),
        "control-plane projection for pool {allowance_pool_id} does not advertise supports_observation_reconcile"
    );
    let reconcile_url = arguments.control_endpoint.join(&format!(
        "api/v1/lightsail/allowance-pools/{allowance_pool_id}:reconcile-observations"
    ))?;
    // S1: Hold the per-pool ledger lease across revalidation, the fence POST,
    // and response application so no concurrent poll can promote a pending
    // submission that this plan would fence.
    let lease = ReconciliationLease::acquire(state_dir, allowance_pool_id, plan)?;
    let reconciled = response_json(
        client
            .post(reconcile_url)
            .bearer_auth(token)
            .timeout(RECONCILE_REQUEST_TIMEOUT)
            .json(&plan.body)
            .send()
            .await?,
    )
    .await?;
    lease.apply(&reconciled)?;
    let pools_url = arguments
        .control_endpoint
        .join("api/v1/lightsail/allowance-pools")?;
    response_json(client.get(pools_url).bearer_auth(token).send().await?).await
}

async fn reconcile_pool_projection_if_needed(
    arguments: &Arguments,
    state_dir: &Path,
    client: &Client,
    token: &str,
    pools: &Value,
    allowance_pool_id: &str,
) -> Result<Option<Value>> {
    let Some(plan) = inspect_ledger_reconciliation_needs(state_dir, pools, allowance_pool_id)?
    else {
        return Ok(None);
    };
    Ok(Some(
        execute_reconciliation_plan(
            arguments,
            state_dir,
            client,
            token,
            pools,
            allowance_pool_id,
            &plan,
        )
        .await?,
    ))
}

async fn observe_with_bounded_reconciliation(
    arguments: &Arguments,
    state_dir: &Path,
    client: &Client,
    token: &str,
    active_pools: &Value,
    allowance_pool_id: &str,
    passes_already_used: usize,
) -> Result<Option<ObservedPoolSubmission>> {
    // S7: Capacity fencing, outstanding-intent replay, and targeted identity
    // reconciliation each get their own pass within one shared per-poll budget
    // that also counts any preflight reconciliation POST.
    let mut pools = active_pools.clone();
    for pass in passes_already_used..=MAX_SAME_POLL_RECONCILIATION_PASSES {
        match observe_or_reconcile_with_state_dir(
            &pools,
            allowance_pool_id,
            &arguments.aws_profile,
            Some(state_dir),
        )? {
            ObservePoolOutcome::Dormant => return Ok(None),
            ObservePoolOutcome::Submit(submission) => return Ok(Some(submission)),
            ObservePoolOutcome::NeedsReconciliation(plan) => {
                ensure!(
                    pass < MAX_SAME_POLL_RECONCILIATION_PASSES,
                    "pool {allowance_pool_id} still requires observation reconciliation ({}) after {MAX_SAME_POLL_RECONCILIATION_PASSES} same-poll reconciliation passes",
                    plan.body["fence_observation_ids"]
                );
                pools = execute_reconciliation_plan(
                    arguments,
                    state_dir,
                    client,
                    token,
                    &pools,
                    allowance_pool_id,
                    &plan,
                )
                .await?;
            }
        }
    }
    unreachable!("the final reconciliation pass always returns or fails closed")
}

async fn process_pool(
    arguments: &Arguments,
    state_dir: &Path,
    client: &Client,
    token: &str,
    pools: &Value,
    observation_url: &Url,
    allowance_pool_id: &str,
) -> Result<()> {
    // F8: Skip frozen/closed pools cleanly before AWS collection so they never
    // block unrelated healthy pools in the same run.
    if !pool_is_open(pools, allowance_pool_id)? {
        println!(
            "{}",
            json!({
                "allowance_pool_id": allowance_pool_id,
                "state": "skipped",
                "reason": "pool_not_open"
            })
        );
        return Ok(());
    }
    if arguments.if_current && !billing_month_is_current_or_settling(pools, allowance_pool_id)? {
        println!(
            "{}",
            json!({
                "allowance_pool_id": allowance_pool_id,
                "state": "skipped",
                "reason": "billing_month_not_current"
            })
        );
        return Ok(());
    }
    let refreshed_pools = reconcile_pool_projection_if_needed(
        arguments,
        state_dir,
        client,
        token,
        pools,
        allowance_pool_id,
    )
    .await?;
    let active_pools = refreshed_pools.as_ref().unwrap_or(pools);
    let Some(submission) = observe_with_bounded_reconciliation(
        arguments,
        state_dir,
        client,
        token,
        active_pools,
        allowance_pool_id,
        usize::from(refreshed_pools.is_some()),
    )
    .await?
    else {
        println!(
            "{}",
            json!({
                "allowance_pool_id": allowance_pool_id,
                "state": "dormant",
                "reason": "no_live_matching_instances"
            })
        );
        return Ok(());
    };
    let (status, accepted) = response_status_and_json(
        client
            .post(observation_url.clone())
            .bearer_auth(token)
            .header("idempotency-key", &submission.idempotency_key)
            .json(&submission.body)
            .send()
            .await?,
    )
    .await?;
    if !status.is_success() {
        if is_authoritative_observation_rejection(status.as_u16(), &accepted) {
            retire_rejected_pending_submission_for_response(
                state_dir,
                allowance_pool_id,
                &submission.billing_month,
                &submission.observation_id,
                submission.submission_revision,
                status.as_u16(),
                &accepted,
            )?;
        }
        bail!("control plane returned HTTP {status}: {accepted}");
    }
    mark_observation_accepted(
        state_dir,
        allowance_pool_id,
        &submission.billing_month,
        &submission.observation_id,
        submission.submission_revision,
    )?;
    println!("{}", serde_json::to_string(&accepted)?);
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let arguments = Arguments::parse();
    if arguments.control_endpoint.scheme() != "https"
        && arguments.control_endpoint.host_str() != Some("localhost")
    {
        bail!("control endpoint must use HTTPS except on localhost");
    }
    let state_dir = resolve_state_dir(arguments.state_dir.clone())?;
    let token = private_token(
        &arguments.control_api_token_file,
        is_systemd_credential(&arguments.control_api_token_file),
    )?;
    let client = Client::new();
    let pool_url = arguments
        .control_endpoint
        .join("api/v1/lightsail/allowance-pools")
        .context("build pool URL")?;
    let pools = response_json(client.get(pool_url).bearer_auth(&token).send().await?).await?;
    let observation_url = arguments
        .control_endpoint
        .join("api/v1/lightsail/network-observations")
        .context("build observation URL")?;
    let mut failures = Vec::new();
    for allowance_pool_id in &arguments.allowance_pool_id {
        if let Err(error) = process_pool(
            &arguments,
            &state_dir,
            &client,
            &token,
            &pools,
            &observation_url,
            allowance_pool_id,
        )
        .await
        {
            eprintln!(
                "{}",
                json!({
                    "allowance_pool_id": allowance_pool_id,
                    "state": "error",
                    "error": error.to_string()
                })
            );
            failures.push(format!("{allowance_pool_id}: {error:#}"));
        }
    }
    if !failures.is_empty() {
        bail!(
            "one or more allowance pool observations failed: {}",
            failures.join("; ")
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn credential_file_must_be_private() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("token");
        fs::write(&path, "a-secure-control-token-value-0001\n").unwrap();
        #[cfg(unix)]
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            private_token(&path, false).unwrap(),
            "a-secure-control-token-value-0001"
        );
        #[cfg(unix)]
        {
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(private_token(&path, false).is_err());
            assert_eq!(
                private_token(&path, true).unwrap(),
                "a-secure-control-token-value-0001"
            );
        }
    }

    #[test]
    fn o6_resolve_state_dir_prefers_explicit_and_falls_back_to_default() {
        assert_eq!(
            resolve_state_dir(Some(PathBuf::from("/var/lib/carrack-observer"))).unwrap(),
            PathBuf::from("/var/lib/carrack-observer")
        );
        if std::env::var_os("XDG_STATE_HOME").is_some() || std::env::var_os("HOME").is_some() {
            let fallback = resolve_state_dir(None).unwrap();
            assert_eq!(fallback, default_state_dir().unwrap());
            assert_eq!(
                resolve_state_dir(Some(PathBuf::new())).unwrap(),
                default_state_dir().unwrap()
            );
        }
    }

    #[test]
    fn only_the_exact_systemd_credential_directory_is_recognized() {
        let directory = Path::new("/run/credentials/example.service");
        assert!(path_is_systemd_credential(
            &directory.join("token"),
            directory
        ));
        assert!(!path_is_systemd_credential(
            Path::new("/run/credentials/other.service/token"),
            directory
        ));
        assert!(!path_is_systemd_credential(
            Path::new("/tmp/example.service/token"),
            Path::new("/tmp/example.service")
        ));
    }
}
