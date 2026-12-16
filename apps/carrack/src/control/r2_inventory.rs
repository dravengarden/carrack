//! Resumable metadata inventory; saved pages are the source of report totals.

use super::{ControlClient, print_json};
use anyhow::{Context as _, Result, bail};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{OpenOptions, read};
use std::io::Write as _;
use std::path::Path;

#[derive(Default, Serialize, Deserialize)]
struct Totals {
    objects: u64,
    bytes: u64,
}

pub(super) async fn run(
    control: &ControlClient,
    bucket: &str,
    output: &Path,
    max_pages: u32,
) -> Result<()> {
    if max_pages == 0 || max_pages > 10_000 {
        bail!("max-pages must be between 1 and 10000");
    }
    std::fs::create_dir_all(output).context("create inventory directory")?;
    // A create-new lock excludes concurrent writers. A crash leaves evidence for operator review.
    let lock_path = output.join("inventory.lock");
    let mut lock = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&lock_path)
        .context(
            "inventory is locked; inspect any previous process before removing inventory.lock",
        )?;
    writeln!(lock, "{}", std::process::id())?;
    let result = scan(control, bucket, output, max_pages).await;
    std::fs::remove_file(lock_path).context("release inventory lock")?;
    result
}

async fn scan(control: &ControlClient, bucket: &str, output: &Path, max_pages: u32) -> Result<()> {
    let mut cursor: Option<String> = None;
    let mut seen_cursors = BTreeSet::new();
    let mut seen_keys = BTreeSet::new();
    let mut totals: BTreeMap<String, Totals> = BTreeMap::new();
    let mut namespaces: BTreeMap<String, Totals> = BTreeMap::new();
    let mut ownership: BTreeMap<String, Totals> = BTreeMap::new();
    let mut digest = Sha256::new();
    let mut complete = false;
    let mut pages = 0_u32;
    let mut fetched = 0_u32;
    let mut started = None;
    let mut ended = None;
    loop {
        if pages >= 10_000 {
            bail!("total inventory exceeds 10000 pages; use a narrower future inventory scope");
        }
        let path = output.join(format!("page-{pages:06}.json"));
        let bytes = if path.exists() {
            read(&path).context("read saved page")?
        } else {
            if complete || fetched >= max_pages {
                break;
            }
            let response = fetch(control, bucket, cursor.as_deref()).await?;
            let envelope = json!({"request_cursor": cursor, "page": response});
            let bytes = serde_json::to_vec_pretty(&envelope)?;
            persist_new(&path, &bytes)?;
            fetched += 1;
            bytes
        };
        if complete {
            bail!("saved pages continue after a completed inventory");
        }
        let envelope: Value = serde_json::from_slice(&bytes)?;
        if envelope["request_cursor"] != json!(cursor) {
            bail!("saved page cursor chain mismatch");
        }
        let page = &envelope["page"];
        if page["schema"] != "carrack-r2-residual-inventory-page/v1" || page["bucket"] != bucket {
            bail!("saved page schema or bucket mismatch");
        }
        let objects = page["objects"].as_array().context("page objects missing")?;
        for object in objects {
            let key = object["key"].as_str().context("key missing")?;
            if !seen_keys.insert(key.to_owned()) {
                bail!("duplicate key across inventory pages; start a fresh scan");
            }
            let size = object["bytes"].as_u64().context("size missing")?;
            let kind = object["kind"].as_str().context("kind missing")?;
            add(&mut totals, kind, size)?;
            let owner = object["task_id_hint"].as_str().and_then(|id| {
                page["task_owners"]
                    .as_array()?
                    .iter()
                    .find(|owner| owner["task_id"] == id)
            });
            let owner_state = owner
                .and_then(|owner| owner["state"].as_str())
                .unwrap_or("not_resolved_by_task_namespace");
            add(&mut ownership, owner_state, size)?;
            let namespace = key.split('/').take(2).collect::<Vec<_>>().join("/");
            add(&mut namespaces, &namespace, size)?;
        }
        let truncated = page["truncated"]
            .as_bool()
            .context("truncated flag missing")?;
        cursor = page["cursor"].as_str().map(str::to_owned);
        if truncated {
            let next = cursor
                .as_ref()
                .filter(|s| !s.is_empty())
                .context("truncated page has no cursor")?;
            if !seen_cursors.insert(next.clone()) {
                bail!("repeated inventory cursor");
            }
        }
        complete = !truncated;
        started = started.or(page["started_at_ms"].as_u64());
        ended = page["completed_at_ms"].as_u64();
        digest.update(&bytes);
        pages += 1;
        progress(bucket, pages, seen_keys.len(), complete);
    }
    let report = json!({
        "schema": "carrack-r2-residual-inventory-report/v1", "bucket": bucket,
        "complete": complete, "pages": pages, "started_at_ms": started,
        "completed_at_ms": ended, "page_chain_sha256": hex::encode(digest.finalize()),
        "classification": totals, "namespaces": namespaces, "task_namespace_ownership": ownership,
        "deletion_authorized": false,
        "limitations": ["Live listing is not an atomic snapshot", "Namespace classes and task hints do not prove Hawk byte identity", "No deletion eligibility is inferred from age or task state"]
    });
    let report_path = output.join(format!("report-{pages:06}.json"));
    if !report_path.exists() {
        persist_new(&report_path, &serde_json::to_vec_pretty(&report)?)?;
    }
    print_json(&report)
}

fn progress(bucket: &str, pages: u32, objects: usize, complete: bool) {
    if pages.is_multiple_of(10) || complete {
        eprintln!("{bucket}: {pages} pages, {objects} objects, complete={complete}");
    }
}

async fn fetch(control: &ControlClient, bucket: &str, cursor: Option<&str>) -> Result<Value> {
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    query.append_pair("bucket", bucket);
    if let Some(cursor) = cursor {
        query.append_pair("cursor", cursor);
    }
    control
        .request(
            Method::GET,
            &format!("api/v1/retention/r2-inventory?{}", query.finish()),
            None,
            None,
        )
        .await
}

fn add(groups: &mut BTreeMap<String, Totals>, key: &str, bytes: u64) -> Result<()> {
    let total = groups.entry(key.to_owned()).or_default();
    total.objects = total
        .objects
        .checked_add(1)
        .context("object count overflow")?;
    total.bytes = total
        .bytes
        .checked_add(bytes)
        .context("byte count overflow")?;
    Ok(())
}

pub(super) fn persist_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().context("output parent missing")?;
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    file.persist_noclobber(path)
        .context("persist inventory artifact without overwriting")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client() -> ControlClient {
        ControlClient {
            client: reqwest::Client::new(),
            base_url: "https://localhost/".parse().unwrap(),
            token: "unused-test-token".to_owned(),
        }
    }

    fn saved_page(cursor: &Value, key: &str, truncated: bool, next: &Value) -> Value {
        json!({"request_cursor": cursor, "page": {
            "schema": "carrack-r2-residual-inventory-page/v1", "bucket": "test",
            "objects": [{"key": key, "bytes": 42, "kind": "payload_or_unclassified"}],
            "truncated": truncated, "cursor": next, "started_at_ms": 1, "completed_at_ms": 2
        }})
    }

    #[tokio::test]
    async fn saved_complete_scan_replays_without_network_and_rejects_duplicates() {
        let directory = tempfile::tempdir().unwrap();
        let first = directory.path().join("page-000000.json");
        let second = directory.path().join("page-000001.json");
        persist_new(
            &first,
            &serde_json::to_vec(&saved_page(&Value::Null, "a", true, &json!("next"))).unwrap(),
        )
        .unwrap();
        persist_new(
            &second,
            &serde_json::to_vec(&saved_page(&json!("next"), "b", false, &Value::Null)).unwrap(),
        )
        .unwrap();
        run(&client(), "test", directory.path(), 1).await.unwrap();
        run(&client(), "test", directory.path(), 1).await.unwrap();
        let report: Value =
            serde_json::from_slice(&read(directory.path().join("report-000002.json")).unwrap())
                .unwrap();
        assert_eq!(report["complete"], true);
        assert_eq!(
            report["classification"]["payload_or_unclassified"]["bytes"],
            84
        );
        std::fs::write(
            &second,
            serde_json::to_vec(&saved_page(&json!("next"), "a", false, &Value::Null)).unwrap(),
        )
        .unwrap();
        assert!(
            run(&client(), "test", directory.path(), 1)
                .await
                .unwrap_err()
                .to_string()
                .contains("duplicate key")
        );
        assert!(!directory.path().join("inventory.lock").exists());
    }

    #[test]
    fn counters_reject_overflow() {
        let mut groups = BTreeMap::from([(
            "raw".to_owned(),
            Totals {
                objects: 1,
                bytes: u64::MAX,
            },
        )]);
        assert!(add(&mut groups, "raw", 1).is_err());
    }

    #[test]
    fn artifact_write_never_overwrites_existing_evidence() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("page.json");
        persist_new(&path, b"first").unwrap();
        assert!(persist_new(&path, b"second").is_err());
        assert_eq!(read(path).unwrap(), b"first");
    }
}
