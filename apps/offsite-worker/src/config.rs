//! Worker configuration and encryption keys.

use carrack_backup_pack::ArchiveMasterKey;
use carrack_offsite::KeyText;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use std::collections::BTreeMap;
use worker::Env;
use zeroize::Zeroizing;

const MIB: u64 = 1024 * 1024;

/// Largest plaintext of any bundle.
pub const MAX_BUNDLE_BYTES: u64 = 32 * MIB;
/// Largest configured size. The rest is room for a bundle that is made again
/// from objects that Hawk compressed differently.
const MAX_TARGET_BYTES: u64 = 28 * MIB;

/// One place that receives encrypted copies. Two folders are two sinks.
#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SinkConfig {
    Google { folder_id: String },
}

/// The operator's decision for one dataset.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum DatasetBackup {
    /// Back up to every listed sink.
    Sinks(Vec<String>),
    /// Do not back up, for this reason.
    Exclude(String),
}

/// Non-secret settings.
pub struct Config {
    pub enabled: bool,
    pub sinks: BTreeMap<String, SinkConfig>,
    pub datasets: BTreeMap<String, DatasetBackup>,
    /// Raw bucket name to Worker binding.
    pub buckets: BTreeMap<String, String>,
    pub bundle_bytes: u64,
    pub active_key: u32,
    /// Key number to `key_id` fingerprint, as confirmed by the operator.
    pub fingerprints: BTreeMap<u32, String>,
    /// Replaces the Google origins in local tests. Loopback only.
    pub google_test_origin: Option<String>,
}

fn variable(env: &Env, name: &str) -> Result<String, String> {
    env.var(name)
        .map(|value| value.to_string())
        .map_err(|_| format!("config_missing:{name}"))
}

/// Reads a JSON variable.
fn json<T: DeserializeOwned>(env: &Env, name: &str) -> Result<T, String> {
    env.object_var(name)
        .ok()
        .and_then(|value: serde_json::Value| serde_json::from_value(value).ok())
        .ok_or_else(|| format!("config_invalid:{name}"))
}

impl Config {
    pub fn load(env: &Env) -> Result<Self, String> {
        let bundle_bytes = variable(env, "OFFSITE_BUNDLE_MIB")?
            .parse::<u64>()
            .ok()
            .and_then(|value| value.checked_mul(MIB))
            .filter(|value| (8 * MIB..=MAX_TARGET_BYTES).contains(value))
            .ok_or("config_invalid:OFFSITE_BUNDLE_MIB")?;
        let active_key = variable(env, "OFFSITE_ACTIVE_KEY")?
            .parse()
            .map_err(|_| "config_invalid:OFFSITE_ACTIVE_KEY")?;
        let google_test_origin = env
            .var("OFFSITE_GOOGLE_TEST_ORIGIN")
            .ok()
            .map(|value| value.to_string())
            .filter(|value| !value.is_empty());
        if google_test_origin
            .as_deref()
            .is_some_and(|origin| !origin.starts_with("http://127.0.0.1:"))
        {
            return Err("config_invalid:OFFSITE_GOOGLE_TEST_ORIGIN".to_owned());
        }
        Ok(Self {
            enabled: variable(env, "OFFSITE_ENABLED")? == "true",
            sinks: json(env, "OFFSITE_SINKS")?,
            datasets: json(env, "OFFSITE_DATASETS")?,
            buckets: json(env, "OFFSITE_BUCKETS")?,
            bundle_bytes,
            active_key,
            fingerprints: json(env, "OFFSITE_KEY_FINGERPRINTS")?,
            google_test_origin,
        })
    }
}

impl Config {
    /// Sinks of a dataset, or why it cannot be backed up.
    pub fn sinks_of(&self, dataset_id: &str) -> Result<Vec<&str>, String> {
        match self.datasets.get(dataset_id) {
            None => Err("has no backup decision".to_owned()),
            Some(DatasetBackup::Exclude(reason)) if reason.trim().is_empty() => {
                Err("is excluded without a reason".to_owned())
            }
            Some(DatasetBackup::Exclude(_)) => Ok(Vec::new()),
            Some(DatasetBackup::Sinks(sinks)) if sinks.is_empty() => {
                Err("has an empty list of sinks".to_owned())
            }
            Some(DatasetBackup::Sinks(sinks)) => sinks
                .iter()
                .map(|sink| {
                    self.sinks
                        .get_key_value(sink)
                        .map(|(sink, _)| sink.as_str())
                        .ok_or_else(|| format!("names the unknown sink {sink}"))
                })
                .collect(),
        }
    }
}

/// Every configured key, checked against its confirmed fingerprint.
pub struct Keys {
    active: u32,
    keys: BTreeMap<u32, ArchiveMasterKey>,
}

impl Keys {
    /// Loads all keys. Refuses to continue unless every configured number has a
    /// secret whose fingerprint the operator confirmed.
    pub fn load(env: &Env, config: &Config) -> Result<Self, String> {
        let mut keys = BTreeMap::new();
        for (number, fingerprint) in &config.fingerprints {
            let text = env
                .secret(&format!("OFFSITE_KEY_{number}"))
                .map(|value| Zeroizing::new(value.to_string()))
                .map_err(|_| format!("key_missing:{number}"))?;
            let parsed = KeyText::parse(&text).map_err(|_| format!("key_invalid:{number}"))?;
            let key = ArchiveMasterKey::from_bytes(*parsed.bytes());
            if parsed.number() != *number || key.key_id_hex() != *fingerprint {
                return Err(format!("key_fingerprint_mismatch:{number}"));
            }
            keys.insert(*number, key);
        }
        if !keys.contains_key(&config.active_key) {
            return Err(format!("key_missing:{}", config.active_key));
        }
        Ok(Self {
            active: config.active_key,
            keys,
        })
    }

    pub fn active(&self) -> (u32, &ArchiveMasterKey) {
        (self.active, &self.keys[&self.active])
    }

    pub fn get(&self, number: u32) -> Option<&ArchiveMasterKey> {
        self.keys.get(&number)
    }
}
