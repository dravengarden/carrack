//! Worker configuration and encryption keys.

use carrack_backup_pack::ArchiveMasterKey;
use carrack_offsite::KeyText;
use std::collections::BTreeMap;
use worker::Env;
use zeroize::Zeroizing;

const MIB: u64 = 1024 * 1024;

/// Largest bundle plaintext accepted in the configuration.
const MAX_BUNDLE_BYTES: u64 = 32 * MIB;

/// Non-secret settings.
pub struct Config {
    pub enabled: bool,
    pub google_folder_id: String,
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

impl Config {
    pub fn load(env: &Env) -> Result<Self, String> {
        let bundle_bytes = variable(env, "OFFSITE_BUNDLE_MIB")?
            .parse::<u64>()
            .ok()
            .and_then(|value| value.checked_mul(MIB))
            .filter(|value| (8 * MIB..=MAX_BUNDLE_BYTES).contains(value))
            .ok_or("config_invalid:OFFSITE_BUNDLE_MIB")?;
        let fingerprints: BTreeMap<u32, String> =
            serde_json::from_str(&variable(env, "OFFSITE_KEY_FINGERPRINTS")?)
                .map_err(|_| "config_invalid:OFFSITE_KEY_FINGERPRINTS")?;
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
            google_folder_id: variable(env, "OFFSITE_GOOGLE_FOLDER_ID")?,
            bundle_bytes,
            active_key,
            fingerprints,
            google_test_origin,
        })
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
