//! File-based audit records for created Lightsail instances.
//!
//! The carrack checkout keeps one JSON file per created instance under
//! `machines/instances/<instance-name>.json`. A record captures durable
//! facts — identity, region, ARN, reconciliation plan, creation instant,
//! disposition state. Mutable runtime state (delete deadlines, addresses,
//! health) stays in the control plane. The provisioning flow writes a
//! record when an instance is created; the retirement flow flips it to
//! `retired` when the instance is deleted. Records are never deleted.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};

/// Schema identity of one machine instance record file.
pub const RECORD_SCHEMA: &str = "carrack-machine-instance/v1";

/// Disposition of one recorded instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordState {
    /// Created, guarded, and bootstrapped; serving work.
    Active,
    /// Deleted by an approved retirement; the file stays as the audit record.
    Retired,
}

/// One durable machine instance record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MachineInstanceRecord {
    pub schema: String,
    pub instance_name: String,
    pub region: String,
    pub resource_arn: String,
    /// Control-plane reconciliation plan that created the instance; null when
    /// the plan id is not recoverable (backfilled records).
    pub reconciliation_plan_id: Option<String>,
    /// Exact creation instant reported by the provider, RFC3339 UTC.
    pub created_at: String,
    pub state: RecordState,
}

impl MachineInstanceRecord {
    /// Build an active record for one freshly created instance.
    pub fn new(
        instance_name: String,
        region: String,
        resource_arn: String,
        reconciliation_plan_id: Option<String>,
        created_at: DateTime<Utc>,
    ) -> Self {
        Self {
            schema: RECORD_SCHEMA.to_owned(),
            instance_name,
            region,
            resource_arn,
            reconciliation_plan_id,
            created_at: created_at.to_rfc3339_opts(SecondsFormat::Secs, true),
            state: RecordState::Active,
        }
    }

    /// Record file path for one instance under the records directory.
    pub fn path_for(dir: &Path, instance_name: &str) -> PathBuf {
        dir.join(format!("{instance_name}.json"))
    }

    /// Write the record as pretty JSON with a trailing newline.
    pub fn write(&self, dir: &Path) -> Result<PathBuf> {
        let path = Self::path_for(dir, &self.instance_name);
        fs::create_dir_all(dir)
            .with_context(|| format!("create records directory {}", dir.display()))?;
        let body = serde_json::to_string_pretty(self).context("encode machine instance record")?;
        fs::write(&path, format!("{body}\n"))
            .with_context(|| format!("write record {}", path.display()))?;
        Ok(path)
    }

    /// Load and strictly decode one record file.
    pub fn load(dir: &Path, instance_name: &str) -> Result<Self> {
        let path = Self::path_for(dir, instance_name);
        let bytes = fs::read(&path).with_context(|| format!("read record {}", path.display()))?;
        let record: Self = serde_json::from_slice(&bytes)
            .with_context(|| format!("decode record {}", path.display()))?;
        validate(&record, instance_name)?;
        Ok(record)
    }

    /// Flip the disposition of one recorded instance in place.
    pub fn set_state(dir: &Path, instance_name: &str, state: RecordState) -> Result<PathBuf> {
        let mut record = Self::load(dir, instance_name)?;
        record.state = state;
        record.write(dir)
    }
}

fn validate(record: &MachineInstanceRecord, instance_name: &str) -> Result<()> {
    if record.schema != RECORD_SCHEMA {
        bail!("record has unknown schema {}", record.schema);
    }
    if record.instance_name != instance_name {
        bail!(
            "record names instance {} instead of {}",
            record.instance_name,
            instance_name
        );
    }
    DateTime::parse_from_rfc3339(&record.created_at)
        .with_context(|| format!("record has invalid created_at {}", record.created_at))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir() -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        std::env::temp_dir().join(format!(
            "carrack-machine-records-test-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ))
    }

    fn record() -> MachineInstanceRecord {
        MachineInstanceRecord::new(
            "carrack-9559dfd48ba8-1".to_owned(),
            "us-east-1".to_owned(),
            "arn:aws:lightsail:us-east-1:123456789012:Instance/x".to_owned(),
            Some("epo_0123456789abcdef".to_owned()),
            DateTime::parse_from_rfc3339("2026-08-04T08:53:58Z")
                .unwrap()
                .with_timezone(&Utc),
        )
    }

    #[test]
    fn round_trip_write_and_load() {
        let dir = dir();
        let path = record().write(&dir).unwrap();
        assert!(path.ends_with("carrack-9559dfd48ba8-1.json"));
        let loaded = MachineInstanceRecord::load(&dir, "carrack-9559dfd48ba8-1").unwrap();
        assert_eq!(loaded, record());
        assert_eq!(loaded.state, RecordState::Active);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn load_rejects_unknown_fields() {
        let dir = dir();
        let path = MachineInstanceRecord::path_for(&dir, "carrack-9559dfd48ba8-1");
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            &path,
            r#"{
                "schema": "carrack-machine-instance/v1",
                "instance_name": "carrack-9559dfd48ba8-1",
                "region": "us-east-1",
                "resource_arn": "arn:aws:lightsail:us-east-1:123456789012:Instance/x",
                "reconciliation_plan_id": null,
                "created_at": "2026-08-04T08:53:58Z",
                "state": "active",
                "ip_address": "203.0.113.7"
            }"#,
        )
        .unwrap();
        assert!(MachineInstanceRecord::load(&dir, "carrack-9559dfd48ba8-1").is_err());
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn load_rejects_wrong_instance_name() {
        let dir = dir();
        let path = record().write(&dir).unwrap();
        assert!(MachineInstanceRecord::load(&dir, "carrack-other").is_err());
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn set_state_marks_retired_in_place() {
        let dir = dir();
        let path = record().write(&dir).unwrap();
        let written =
            MachineInstanceRecord::set_state(&dir, "carrack-9559dfd48ba8-1", RecordState::Retired)
                .unwrap();
        assert_eq!(written, path);
        let loaded = MachineInstanceRecord::load(&dir, "carrack-9559dfd48ba8-1").unwrap();
        assert_eq!(loaded.state, RecordState::Retired);
        fs::remove_file(path).unwrap();
    }
}
