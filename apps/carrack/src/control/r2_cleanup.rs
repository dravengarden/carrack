//! Propose exact auxiliary objects from a complete inventory to the controller.

use super::{ControlClient, print_json};
use anyhow::{Context as _, Result, bail};
use reqwest::Method;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;
use std::fs::read;
use std::path::Path;

pub(super) async fn run(
    control: &ControlClient,
    inventory: &Path,
    output: &Path,
    execute: bool,
    max_batches: u32,
    audit_reason: &str,
) -> Result<()> {
    if max_batches == 0 || max_batches > 10_000 {
        bail!("max-batches must be between 1 and 10000");
    }
    let (bucket, digest, objects) = proposals(inventory)?;
    std::fs::create_dir_all(output)?;
    let lock_path = output.join("cleanup.lock");
    let _lock = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&lock_path)
        .context("cleanup directory is locked")?;
    let identity = json!({"bucket": bucket, "inventory_digest": digest, "execute": execute, "audit_reason": audit_reason});
    let result = process(control, output, &identity, &objects, max_batches).await;
    std::fs::remove_file(lock_path)?;
    result
}

fn proposals(inventory: &Path) -> Result<(String, String, Vec<Value>)> {
    let mut pages = std::fs::read_dir(inventory)?
        .filter_map(std::result::Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.file_name().is_some_and(|s| {
                s.to_string_lossy().starts_with("page-") && s.to_string_lossy().ends_with(".json")
            })
        })
        .collect::<Vec<_>>();
    pages.sort();
    if pages.is_empty() || pages.len() > 10_000 {
        bail!("expected a bounded complete inventory");
    }
    let report: Value = serde_json::from_slice(&read(
        inventory.join(format!("report-{:06}.json", pages.len())),
    )?)?;
    if report["schema"] != "carrack-r2-residual-inventory-report/v1" || report["complete"] != true {
        bail!("inventory must be complete");
    }
    let bucket = report["bucket"]
        .as_str()
        .context("bucket missing")?
        .to_owned();
    let mut digest = Sha256::new();
    let mut objects = BTreeMap::new();
    for page in pages {
        let bytes = read(page)?;
        digest.update(&bytes);
        let value: Value = serde_json::from_slice(&bytes)?;
        if value["page"]["bucket"] != bucket {
            bail!("inventory bucket mismatch");
        }
        for object in value["page"]["objects"]
            .as_array()
            .context("objects missing")?
        {
            if !matches!(
                object["kind"].as_str(),
                Some("worker_events" | "planning_artifacts")
            ) {
                continue;
            }
            let key = object["key"].as_str().context("key missing")?.to_owned();
            let proposal = json!({"key": key, "etag": object["etag"], "bytes": object["bytes"], "uploaded_at_ms": object["uploaded_at_ms"]});
            if objects.insert(key, proposal).is_some() {
                bail!("duplicate proposal key");
            }
        }
    }
    let digest = hex::encode(digest.finalize());
    if report["page_chain_sha256"] != digest {
        bail!("inventory digest differs from complete report");
    }
    Ok((bucket, digest, objects.into_values().collect()))
}

async fn process(
    control: &ControlClient,
    output: &Path,
    identity: &Value,
    objects: &[Value],
    max_batches: u32,
) -> Result<()> {
    let identity_path = output.join("identity.json");
    if identity_path.exists() {
        let previous: Value = serde_json::from_slice(&read(&identity_path)?)?;
        if previous != *identity {
            bail!("cleanup parameters changed; use a new output directory");
        }
    } else {
        super::r2_inventory::persist_new(&identity_path, &serde_json::to_vec_pretty(identity)?)?;
    }
    let mut states: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let mut reasons: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let mut requests = 0;
    let mut completed = 0;
    for (index, chunk) in objects.chunks(32).enumerate() {
        let path = output.join(format!("batch-{index:06}.json"));
        let response: Value = if path.exists() {
            serde_json::from_slice(&read(path)?)?
        } else {
            if requests >= max_batches {
                break;
            }
            let body = json!({"schema": "carrack-auxiliary-r2-retirement/v1", "bucket": identity["bucket"],
                "execute": identity["execute"], "audit_reason": identity["audit_reason"], "objects": chunk});
            let response = control
                .request(
                    Method::POST,
                    "api/v1/retention/auxiliary-r2-retirements",
                    Some(body.to_string()),
                    None,
                )
                .await?;
            if response["objects"]
                .as_array()
                .context("result objects missing")?
                .iter()
                .any(|o| o["state"] == "retryable_error")
            {
                super::r2_inventory::persist_new(
                    &output.join(format!(
                        "retry-{index:06}-{}.json",
                        chrono::Utc::now().timestamp_millis()
                    )),
                    &serde_json::to_vec_pretty(&response)?,
                )?;
                bail!(
                    "controller reported a retryable error; previous batches are retained, rerun to resume"
                );
            }
            super::r2_inventory::persist_new(&path, &serde_json::to_vec_pretty(&response)?)?;
            requests += 1;
            response
        };
        validate_response(&response, identity, chunk)?;
        for row in response["objects"]
            .as_array()
            .context("result objects missing")?
        {
            add(
                &mut states,
                row["state"].as_str().context("result state missing")?,
                row["object_bytes"]
                    .as_u64()
                    .context("object bytes missing")?,
            )?;
            if let Some(reason) = row["reason"].as_str() {
                add(
                    &mut reasons,
                    reason,
                    row["object_bytes"].as_u64().unwrap_or(0),
                )?;
            }
        }
        completed += chunk.len();
        eprintln!(
            "{}: {completed}/{} auxiliary proposals checked, execute={}",
            identity["bucket"],
            objects.len(),
            identity["execute"]
        );
    }
    let report = json!({"schema": "carrack-auxiliary-r2-retirement-report/v1", "identity": identity,
        "complete": completed == objects.len(), "proposed_objects": objects.len(), "checked_objects": completed,
        "states_count_bytes": states, "reasons_count_bytes": reasons});
    let path = output.join(format!("report-{completed:08}.json"));
    if !path.exists() {
        super::r2_inventory::persist_new(&path, &serde_json::to_vec_pretty(&report)?)?;
    }
    print_json(&report)
}

fn validate_response(response: &Value, identity: &Value, chunk: &[Value]) -> Result<()> {
    if response["schema"] != "carrack-auxiliary-r2-retirement-result/v1"
        || response["bucket"] != identity["bucket"]
        || response["execute"] != identity["execute"]
    {
        bail!("controller response identity mismatch");
    }
    let rows = response["objects"]
        .as_array()
        .context("result objects missing")?;
    let expected: BTreeMap<_, _> = chunk
        .iter()
        .map(|object| (object["key"].as_str().unwrap_or_default(), &object["bytes"]))
        .collect();
    let mut seen = std::collections::BTreeSet::new();
    for row in rows {
        let key = row["key"].as_str().context("result key missing")?;
        if !seen.insert(key) || expected.get(key).copied() != Some(&row["object_bytes"]) {
            bail!("controller result membership mismatch");
        }
    }
    if seen.len() != chunk.len() {
        bail!("controller result is incomplete");
    }
    Ok(())
}

fn add(totals: &mut BTreeMap<String, (u64, u64)>, key: &str, bytes: u64) -> Result<()> {
    let total = totals.entry(key.to_owned()).or_default();
    total.0 = total.0.checked_add(1).context("count overflow")?;
    total.1 = total.1.checked_add(bytes).context("byte count overflow")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn incomplete_or_cross_bucket_results_never_count_as_complete() {
        let identity = json!({"bucket":"b","execute":true});
        let chunk = vec![json!({"key":"k","bytes":7})];
        let mut response = json!({"schema":"carrack-auxiliary-r2-retirement-result/v1","bucket":"b","execute":true,"objects":[]});
        assert!(validate_response(&response, &identity, &chunk).is_err());
        response["objects"] = json!([{"key":"k","object_bytes":7}]);
        assert!(validate_response(&response, &identity, &chunk).is_ok());
        response["bucket"] = json!("other");
        assert!(validate_response(&response, &identity, &chunk).is_err());
    }
}
