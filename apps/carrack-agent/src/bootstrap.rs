//! Executor-local, provider-neutral systemd bootstrap.

use std::{
    fmt::Write as _,
    fs::{self, OpenOptions},
    io::Write as _,
    os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _},
    path::{Component, Path, PathBuf},
    process::Command,
};

use anyhow::{Context as _, Result, bail};
use reqwest::Url;
use serde::{Deserialize, Deserializer, de::Error as _};
use uuid::Uuid;
use zeroize::Zeroizing;

const AGENT_PATH: &str = "/usr/local/libexec/carrack-agent";
const ENV_PATH: &str = "/etc/carrack/carrack-agent.env";
const SECRET_PATH: &str = "/etc/carrack/credentials/executor-bootstrap-secret";
const ENROLL_SERVICE_PATH: &str = "/etc/systemd/system/carrack-agent-enroll.service";
const HEARTBEAT_SERVICE_PATH: &str = "/etc/systemd/system/carrack-agent-heartbeat.service";
const HEARTBEAT_TIMER_PATH: &str = "/etc/systemd/system/carrack-agent-heartbeat.timer";
const COMMAND_INBOX_SERVICE_PATH: &str = "/etc/systemd/system/carrack-agent-command-inbox.service";
const RAW_TRANSFER_SERVICE_PATH: &str = "/etc/systemd/system/carrack-agent-raw-transfer.service";
const RAW_TRANSFER_SOURCE_CREDENTIAL_PATH: &str = "/etc/carrack/credentials/catalog-source.env";

const ENROLL_SERVICE: &str =
    include_str!("../../../config/carrack-agent/carrack-agent-enroll.service");
const HEARTBEAT_SERVICE: &str =
    include_str!("../../../config/carrack-agent/carrack-agent-heartbeat.service");
const HEARTBEAT_TIMER: &str =
    include_str!("../../../config/carrack-agent/carrack-agent-heartbeat.timer");
const COMMAND_INBOX_SERVICE: &str =
    include_str!("../../../config/carrack-agent/carrack-agent-command-inbox.service");
const RAW_TRANSFER_SERVICE: &str =
    include_str!("../../../config/carrack-agent/carrack-agent-raw-transfer.service");

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BootstrapConfig {
    #[serde(deserialize_with = "deserialize_url")]
    control_endpoint: Url,
    #[serde(deserialize_with = "deserialize_url")]
    connect_url: Url,
    bootstrap_username: String,
    executor_id: String,
    executor_generation: u64,
    provider_resource_identity: String,
    role: String,
    capabilities_digest_hex: String,
    #[serde(default, deserialize_with = "deserialize_optional_url")]
    r2_endpoint: Option<Url>,
    spool_directory: PathBuf,
    spool_limit_bytes: u64,
    expected_release_sha256_hex: String,
}

fn deserialize_url<'de, D>(deserializer: D) -> Result<Url, D::Error>
where
    D: Deserializer<'de>,
{
    let value = String::deserialize(deserializer)?;
    Url::parse(&value).map_err(D::Error::custom)
}

fn deserialize_optional_url<'de, D>(deserializer: D) -> Result<Option<Url>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer)?
        .map(|value| Url::parse(&value).map_err(D::Error::custom))
        .transpose()
}

impl BootstrapConfig {
    pub(crate) fn load(path: &Path) -> Result<Self> {
        let bytes =
            fs::read(path).with_context(|| format!("read bootstrap config {}", path.display()))?;
        if bytes.len() > 16 * 1024 {
            bail!("bootstrap config exceeds 16 KiB");
        }
        let config: Self = serde_json::from_slice(&bytes).context("decode bootstrap config")?;
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<()> {
        if self.control_endpoint.scheme() != "https"
            || self.control_endpoint.host_str().is_none()
            || !self.control_endpoint.username().is_empty()
            || self.control_endpoint.password().is_some()
            || self.control_endpoint.query().is_some()
            || self.control_endpoint.fragment().is_some()
            || self.connect_url.scheme() != "https"
            || self.connect_url.origin() != self.control_endpoint.origin()
            || !self.connect_url.username().is_empty()
            || self.connect_url.password().is_some()
            || self.connect_url.query().is_some()
            || self.connect_url.fragment().is_some()
            || !valid_connect_path(self.connect_url.path())
        {
            bail!("control and connect URLs must use the same credential-free HTTPS origin");
        }
        if !safe_name(&self.executor_id)
            || !safe_name(&self.role)
            || self.executor_generation == 0
            || self.bootstrap_username
                != format!("{}@{}", self.executor_id, self.executor_generation)
            || !safe_resource_identity(&self.provider_resource_identity)
            || !lower_hex_digest(&self.capabilities_digest_hex)
            || !lower_hex_digest(&self.expected_release_sha256_hex)
            || !safe_absolute_path(&self.spool_directory)
            || self.spool_limit_bytes == 0
            || self.r2_endpoint.as_ref().is_some_and(|endpoint| {
                endpoint.scheme() != "https"
                    || endpoint.host_str().is_none()
                    || !endpoint.username().is_empty()
                    || endpoint.password().is_some()
                    || endpoint.query().is_some()
                    || endpoint.fragment().is_some()
            })
            || (self.role == "historical-transfer" && self.r2_endpoint.is_none())
        {
            bail!("bootstrap config is invalid");
        }
        Ok(())
    }

    fn environment(&self) -> String {
        let mut environment = format!(
            concat!(
                "CARRACK_CONTROL_ENDPOINT={}\n",
                "CARRACK_CONNECT_URL={}\n",
                "CARRACK_BOOTSTRAP_USERNAME={}\n",
                "CARRACK_EXECUTOR_ID={}\n",
                "CARRACK_EXECUTOR_GENERATION={}\n",
                "CARRACK_PROVIDER_RESOURCE_IDENTITY={}\n",
                "CARRACK_EXECUTOR_ROLE={}\n",
                "CARRACK_CAPABILITIES_DIGEST_HEX={}\n",
                "CARRACK_SPOOL_DIRECTORY={}\n",
                "CARRACK_SPOOL_LIMIT_BYTES={}\n"
            ),
            self.control_endpoint,
            self.connect_url,
            self.bootstrap_username,
            self.executor_id,
            self.executor_generation,
            self.provider_resource_identity,
            self.role,
            self.capabilities_digest_hex,
            self.spool_directory.display(),
            self.spool_limit_bytes
        );
        if let Some(endpoint) = &self.r2_endpoint {
            let _ = writeln!(environment, "CARRACK_R2_ENDPOINT={endpoint}");
        }
        environment
    }
}

pub(crate) fn bootstrap(
    config: &BootstrapConfig,
    secret: &Zeroizing<String>,
    running_release_sha256_hex: &str,
) -> Result<()> {
    require_root()?;
    if running_release_sha256_hex != config.expected_release_sha256_hex {
        bail!("running carrack-agent release does not match the approved digest");
    }
    validate_secret(secret)?;
    install_common(config)?;
    install_secret(SECRET_PATH, secret)?;
    systemctl(&["daemon-reload"])?;
    if let Err(error) = systemctl(&["start", "carrack-agent-enroll.service"]) {
        return Err(error).context(
            "executor enrollment failed; the root-only source secret was retained for retry",
        );
    }
    remove_secret(SECRET_PATH)?;
    activate_runtime_services(config).context(
        "executor enrolled but runtime service activation failed; run carrack-agent reconcile locally",
    )
}

pub(crate) fn reconcile(config: &BootstrapConfig, running_release_sha256_hex: &str) -> Result<()> {
    require_root()?;
    if running_release_sha256_hex != config.expected_release_sha256_hex {
        bail!("running carrack-agent release does not match the approved digest");
    }
    if !Path::new("/var/lib/carrack-agent/identity/key.pem").is_file() {
        bail!("executor identity is absent; bootstrap enrollment is required");
    }
    install_common(config)?;
    systemctl(&["daemon-reload"])?;
    activate_runtime_services(config)
}

fn install_common(config: &BootstrapConfig) -> Result<()> {
    ensure_directory("/usr/local/libexec", 0o755)?;
    ensure_directory("/etc/carrack", 0o755)?;
    ensure_directory("/etc/carrack/credentials", 0o700)?;
    ensure_directory(
        config
            .spool_directory
            .to_str()
            .context("spool directory path is not UTF-8")?,
        0o700,
    )?;
    let executable = std::env::current_exe().context("resolve running carrack-agent")?;
    atomic_replace(AGENT_PATH, &fs::read(executable)?, 0o755)?;
    atomic_replace(ENV_PATH, config.environment().as_bytes(), 0o600)?;
    atomic_replace(ENROLL_SERVICE_PATH, ENROLL_SERVICE.as_bytes(), 0o644)?;
    atomic_replace(HEARTBEAT_SERVICE_PATH, HEARTBEAT_SERVICE.as_bytes(), 0o644)?;
    atomic_replace(HEARTBEAT_TIMER_PATH, HEARTBEAT_TIMER.as_bytes(), 0o644)?;
    atomic_replace(
        COMMAND_INBOX_SERVICE_PATH,
        COMMAND_INBOX_SERVICE.as_bytes(),
        0o644,
    )?;
    atomic_replace(
        RAW_TRANSFER_SERVICE_PATH,
        RAW_TRANSFER_SERVICE.as_bytes(),
        0o644,
    )?;
    ensure_directory("/etc/carrack/jobs", 0o700)?;
    ensure_directory("/var/lib/carrack/jobs", 0o700)?;
    if config.role == "historical-transfer" {
        ensure_directory("/var/lib/carrack-agent/raw-transfer", 0o700)?;
        let metadata = fs::metadata(RAW_TRANSFER_SOURCE_CREDENTIAL_PATH)
            .context("historical-transfer source credential is absent")?;
        if !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0 {
            bail!("historical-transfer source credential must be root-only");
        }
    }
    Ok(())
}

fn activate_runtime_services(config: &BootstrapConfig) -> Result<()> {
    systemctl(&["enable", "--now", "carrack-agent-heartbeat.timer"])?;
    systemctl(&["enable", "--now", "carrack-agent-command-inbox.service"])?;
    if config.role == "historical-transfer" {
        systemctl(&["enable", "--now", "carrack-agent-raw-transfer.service"])?;
    } else {
        systemctl(&["disable", "--now", "carrack-agent-raw-transfer.service"])?;
    }
    Ok(())
}

fn validate_secret(secret: &str) -> Result<()> {
    let value = secret.trim();
    if value.len() != 43
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        bail!("bootstrap secret is invalid");
    }
    Ok(())
}

fn install_secret(path: &str, secret: &str) -> Result<()> {
    let path = Path::new(path);
    if path.exists() {
        let metadata = fs::metadata(path)?;
        if !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0 {
            bail!("existing bootstrap secret is not root-only");
        }
        let existing = Zeroizing::new(fs::read_to_string(path)?);
        if existing.trim() != secret.trim() {
            bail!("existing bootstrap secret differs from supplied retry secret");
        }
        return Ok(());
    }
    create_new(path, format!("{}\n", secret.trim()).as_bytes(), 0o600)
}

fn require_root() -> Result<()> {
    if fs::metadata("/proc/self")?.uid() != 0 {
        bail!("bootstrap and reconcile must run as root");
    }
    Ok(())
}

fn ensure_directory(path: &str, mode: u32) -> Result<()> {
    fs::create_dir_all(path)?;
    let metadata = fs::metadata(path)?;
    if !metadata.is_dir() {
        bail!("installed directory path is not a directory");
    }
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}

fn remove_secret(path: &str) -> Result<()> {
    let path = Path::new(path);
    fs::remove_file(path).context("remove consumed bootstrap secret source")?;
    sync_parent(path)
}

fn atomic_replace(path: &str, bytes: &[u8], mode: u32) -> Result<()> {
    let path = Path::new(path);
    let parent = path.parent().context("installed path has no parent")?;
    fs::create_dir_all(parent)?;
    let temporary = parent.join(format!(
        ".carrack-install-{}.partial",
        Uuid::new_v4().simple()
    ));
    create_new(&temporary, bytes, mode)?;
    fs::rename(&temporary, path)?;
    sync_parent(path)
}

fn create_new(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let parent = path.parent().context("output path has no parent")?;
    fs::create_dir_all(parent)?;
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)?;
    output.write_all(bytes)?;
    output.sync_all()?;
    drop(output);
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    sync_parent(path)
}

fn sync_parent(path: &Path) -> Result<()> {
    fs::File::open(path.parent().context("path has no parent")?)?
        .sync_all()
        .context("sync parent directory")
}

fn systemctl(arguments: &[&str]) -> Result<()> {
    let status = Command::new("systemctl")
        .args(arguments)
        .status()
        .with_context(|| format!("run systemctl {}", arguments.join(" ")))?;
    if !status.success() {
        bail!("systemctl {} exited with {}", arguments.join(" "), status);
    }
    Ok(())
}

fn safe_name(value: &str) -> bool {
    (3..=128).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || (index > 0 && matches!(byte, b'.' | b'_' | b':' | b'-'))
        })
}

fn safe_resource_identity(value: &str) -> bool {
    (3..=256).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| {
            byte.is_ascii_alphanumeric()
                || (index > 0 && matches!(byte, b'.' | b'_' | b':' | b'/' | b'-'))
        })
}

fn lower_hex_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_connect_path(path: &str) -> bool {
    let Some(enrollment_id) = path
        .strip_prefix("/api/v1/executor-enrollments/")
        .and_then(|value| value.strip_suffix("/connect"))
    else {
        return false;
    };
    enrollment_id.len() == 47
        && enrollment_id.starts_with("enroll_")
        && enrollment_id[7..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn safe_absolute_path(path: &Path) -> bool {
    path.is_absolute()
        && path.components().all(|component| match component {
            Component::RootDir => true,
            Component::Normal(value) => value.to_str().is_some_and(|value| {
                !value.is_empty()
                    && value.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
                    })
            }),
            _ => false,
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> BootstrapConfig {
        BootstrapConfig {
            control_endpoint: "https://control.example.com".parse().unwrap(),
            connect_url:
                "https://control.example.com/api/v1/executor-enrollments/enroll_0123456789abcdef0123456789abcdef01234567/connect"
                    .parse()
                    .unwrap(),
            bootstrap_username: "executor-1@2".to_owned(),
            executor_id: "executor-1".to_owned(),
            executor_generation: 2,
            provider_resource_identity: "aws:lightsail:ap-northeast-1:instance/test".to_owned(),
            role: "hyperliquid-recorder".to_owned(),
            capabilities_digest_hex: "1".repeat(64),
            r2_endpoint: None,
            spool_directory: PathBuf::from("/var/lib/carrack-telemetry-spool"),
            spool_limit_bytes: 1024,
            expected_release_sha256_hex: "2".repeat(64),
        }
    }

    #[test]
    fn config_is_strict_and_environment_contains_no_secret() {
        let config = config();
        config.validate().unwrap();
        let environment = config.environment();
        assert!(environment.contains("CARRACK_EXECUTOR_ID=executor-1\n"));
        assert!(!environment.contains("SECRET"));
        assert!(!environment.contains("CARRACK_R2_ENDPOINT"));
        assert!(HEARTBEAT_SERVICE.contains("CapabilityBoundingSet=CAP_DAC_READ_SEARCH"));
        assert!(!HEARTBEAT_SERVICE.contains("CAP_DAC_OVERRIDE"));
        assert!(COMMAND_INBOX_SERVICE.contains("run-command-inbox"));
        assert!(COMMAND_INBOX_SERVICE.contains("/var/lib/carrack-agent/commands.sqlite3"));
        assert!(COMMAND_INBOX_SERVICE.contains("CapabilityBoundingSet=CAP_DAC_READ_SEARCH"));
        assert!(!COMMAND_INBOX_SERVICE.contains("CAP_DAC_OVERRIDE"));
        assert!(RAW_TRANSFER_SERVICE.contains("RuntimeDirectory=carrack-transfer"));
        assert!(RAW_TRANSFER_SERVICE.contains("RuntimeDirectoryMode=0755"));
    }

    #[test]
    fn config_rejects_origin_and_username_drift() {
        let mut config = config();
        config.connect_url = "https://other.example.com/connect".parse().unwrap();
        assert!(config.validate().is_err());
        config.connect_url = "https://control.example.com/connect".parse().unwrap();
        config.bootstrap_username = "other@2".to_owned();
        assert!(config.validate().is_err());
    }

    #[test]
    fn atomic_replace_is_durable_and_sets_exact_mode() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("installed");
        atomic_replace(path.to_str().unwrap(), b"first", 0o600).unwrap();
        atomic_replace(path.to_str().unwrap(), b"second", 0o644).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"second");
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o644
        );
    }

    #[test]
    fn validates_exact_bootstrap_secret_shape() {
        assert!(validate_secret(&"a".repeat(43)).is_ok());
        assert!(validate_secret(&"a".repeat(42)).is_err());
        assert!(validate_secret(&format!("{}\n", "a".repeat(43))).is_ok());
        assert!(validate_secret(&format!("{}!", "a".repeat(42))).is_err());
    }
}
