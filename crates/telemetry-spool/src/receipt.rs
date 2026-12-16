//! Signed, replay-safe delivery of durable telemetry upload receipts.

use std::{
    fs,
    path::{Path, PathBuf},
};

use carrack_agent::{ExecutorPrivateKey, SignedHttpClient};
use reqwest::{Method, StatusCode, Url};

const REPORT_PATH: &str = "/api/v1/executor-telemetry:report";

/// Non-secret identity and transport configuration for receipt reporting.
#[derive(Clone, Debug)]
pub struct ReceiptReporterConfig {
    /// Carrack control-plane base URL.
    pub control_endpoint: Url,
    /// Registered executor ID.
    pub executor_id: String,
    /// Active executor generation.
    pub executor_generation: u64,
    /// Directory containing content-addressed receipt JSON.
    pub receipt_directory: PathBuf,
    /// systemd credential file name containing the PKCS#8 P-256 PEM key.
    pub key_credential: String,
}

/// Low-frequency signed receipt sender.
pub struct ReceiptReporter {
    config: ReceiptReporterConfig,
    client: SignedHttpClient,
}

impl ReceiptReporter {
    /// Loads the root-only systemd credential and creates a bounded HTTP client.
    ///
    /// # Errors
    ///
    /// Returns an error for unsafe identity, endpoint, credential, or client setup.
    pub fn from_systemd_credential(config: ReceiptReporterConfig) -> Result<Self, Error> {
        if !safe_executor_id(&config.executor_id)
            || config.executor_generation == 0
            || config.key_credential.is_empty()
            || config.key_credential.contains('/')
        {
            return Err(Error::InvalidConfig);
        }
        let credential_directory =
            std::env::var_os("CREDENTIALS_DIRECTORY").ok_or(Error::MissingCredentialDirectory)?;
        let key_path = Path::new(&credential_directory).join(&config.key_credential);
        let signer = ExecutorPrivateKey::load_systemd_credential(&key_path)?
            .signer(config.executor_id.clone(), config.executor_generation)?;
        let client = SignedHttpClient::new(config.control_endpoint.clone(), signer)?;
        fs::create_dir_all(&config.receipt_directory)?;
        Ok(Self { config, client })
    }

    /// Sends the oldest durable receipt and deletes it only after acceptance.
    ///
    /// Returns `Ok(false)` when the outbox is empty.
    ///
    /// # Errors
    ///
    /// Returns an error while retaining the receipt on any local or remote failure.
    pub async fn report_oldest(&self) -> Result<bool, Error> {
        let Some(path) = oldest_receipt(&self.config.receipt_directory)? else {
            return Ok(false);
        };
        let body = fs::read(&path)?;
        let response = self
            .client
            .send(Method::POST, REPORT_PATH, Some("application/json"), body)
            .await?;
        if !response.status().is_success() {
            return Err(Error::RemoteStatus(response.status()));
        }
        fs::remove_file(path)?;
        fs::File::open(&self.config.receipt_directory)?.sync_all()?;
        Ok(true)
    }
}

fn safe_executor_id(value: &str) -> bool {
    (3..=128).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'a'..=b'z' | b'0'..=b'9' => true,
            b'.' | b'_' | b':' | b'-' => index != 0,
            _ => false,
        })
}

fn oldest_receipt(directory: &Path) -> Result<Option<PathBuf>, Error> {
    let mut receipts = fs::read_dir(directory)?
        .filter_map(Result::ok)
        .filter(|entry| {
            entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.ends_with(".receipt.json"))
        })
        .map(|entry| {
            let modified = entry.metadata()?.modified()?;
            Ok((modified, entry.path()))
        })
        .collect::<Result<Vec<_>, std::io::Error>>()?;
    receipts.sort();
    Ok(receipts.first().map(|(_, path)| path.clone()))
}

/// Receipt reporting failure.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Identity, generation, or credential name is unsafe.
    #[error("invalid receipt reporter configuration")]
    InvalidConfig,
    /// systemd did not provide its credential directory.
    #[error("missing systemd credentials directory")]
    MissingCredentialDirectory,
    /// Shared executor identity loading or signing failed.
    #[error(transparent)]
    ExecutorIdentity(#[from] carrack_agent::Error),
    /// Control plane rejected the signed receipt.
    #[error("control plane rejected telemetry receipt with {0}")]
    RemoteStatus(StatusCode),
    /// Local I/O failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}
