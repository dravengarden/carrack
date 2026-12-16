//! Exact Lightsail self-delete guard for disposable Carrack executors.

use std::{
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context as _, Result, bail};
use carrack_transfer::lightsail::{SessionCredentials, delete_instance};
use chrono::{DateTime, Utc};
use clap::Parser;
use serde::Deserialize;
use serde_json::json;

#[derive(Debug, Parser)]
#[command(about = "Delete one exact Lightsail instance using scoped temporary credentials")]
struct Arguments {
    /// systemd credential name below `CREDENTIALS_DIRECTORY`.
    #[arg(long, default_value = "self-delete.json")]
    credential_name: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeleteCredential {
    schema: String,
    instance_arn: String,
    instance_name: String,
    region: String,
    delete_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    access_key_id: String,
    secret_access_key: String,
    session_token: String,
}

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        eprintln!(
            "{}",
            serde_json::to_string(&json!({
                "schema": "carrack-lightsail-self-delete-error/v1",
                "error": error.to_string(),
            }))
            .unwrap_or_else(|_| {
                "{\"schema\":\"carrack-lightsail-self-delete-error/v1\",\"error\":\"encode error\"}"
                    .to_owned()
            })
        );
        std::process::exit(1);
    }
}

async fn run() -> Result<()> {
    let arguments = Arguments::parse();
    let path = credential_path(&arguments.credential_name)?;
    let credential = load_credential(&path, Utc::now())?;
    let credentials = SessionCredentials {
        access_key_id: credential.access_key_id,
        secret_access_key: credential.secret_access_key,
        session_token: credential.session_token,
    };
    let signing_time = Utc::now();
    delete_instance(
        &reqwest::Client::builder()
            .build()
            .context("build Lightsail HTTP client")?,
        &credential.region,
        &credential.instance_name,
        &credentials,
        signing_time,
    )
    .await?;
    println!(
        "{}",
        serde_json::to_string(&json!({
            "schema": "carrack-lightsail-self-delete/v1",
            "instance_name": credential.instance_name,
            "instance_arn": credential.instance_arn,
            "requested_at": Utc::now(),
        }))?
    );
    Ok(())
}

fn credential_path(name: &str) -> Result<PathBuf> {
    if name.is_empty()
        || name.len() > 128
        || name.contains('/')
        || name == "."
        || name == ".."
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        bail!("credential name is invalid");
    }
    let directory = std::env::var_os("CREDENTIALS_DIRECTORY")
        .context("CREDENTIALS_DIRECTORY is required; run under systemd LoadCredential")?;
    Ok(PathBuf::from(directory).join(name))
}

fn load_credential(path: &Path, now: DateTime<Utc>) -> Result<DeleteCredential> {
    let bytes = fs::read(path).with_context(|| format!("read credential {}", path.display()))?;
    if bytes.len() > 16 * 1024 {
        bail!("self-delete credential exceeds 16 KiB");
    }
    let credential: DeleteCredential =
        serde_json::from_slice(&bytes).context("decode self-delete credential")?;
    let arn_fields = credential.instance_arn.split(':').collect::<Vec<_>>();
    let valid_arn = arn_fields.len() == 6
        && arn_fields[0..3] == ["arn", "aws", "lightsail"]
        && arn_fields[3] == credential.region
        && arn_fields[4].len() == 12
        && arn_fields[4].bytes().all(|byte| byte.is_ascii_digit())
        && arn_fields[5]
            .strip_prefix("Instance/")
            .is_some_and(|identity| {
                (8..=128).contains(&identity.len())
                    && identity
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            });
    if credential.schema != "carrack-lightsail-self-delete-credential/v1"
        || !valid_arn
        || credential.delete_at >= credential.expires_at
        || now < credential.delete_at
        || now >= credential.expires_at
        || credential.expires_at - credential.delete_at < chrono::Duration::minutes(10)
    {
        bail!("self-delete credential binding is invalid or not currently due");
    }
    Ok(credential)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(delete_at: &str, expires_at: &str) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "schema": "carrack-lightsail-self-delete-credential/v1",
            "instance_arn":
                "arn:aws:lightsail:ap-northeast-1:123456789012:Instance/carrack-test-0",
            "instance_name": "carrack-test-0",
            "region": "ap-northeast-1",
            "delete_at": delete_at,
            "expires_at": expires_at,
            "access_key_id": "ASIAEXAMPLE",
            "secret_access_key": "secret",
            "session_token": "token"
        }))
        .unwrap()
    }

    #[test]
    fn accepts_only_due_exact_resource_binding() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("credential.json");
        fs::write(&path, body("2026-07-23T00:00:00Z", "2026-07-23T00:15:00Z")).unwrap();
        let now = "2026-07-23T00:05:00Z".parse().unwrap();
        assert!(load_credential(&path, now).is_ok());
    }

    #[test]
    fn rejects_early_expired_and_mismatched_bindings() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("credential.json");
        fs::write(&path, body("2026-07-23T00:10:00Z", "2026-07-23T00:20:00Z")).unwrap();
        assert!(load_credential(&path, "2026-07-23T00:05:00Z".parse().unwrap()).is_err());
        assert!(load_credential(&path, "2026-07-23T00:20:00Z".parse().unwrap()).is_err());
        let drifted = String::from_utf8(body("2026-07-23T00:10:00Z", "2026-07-23T00:20:00Z"))
            .unwrap()
            .replacen("ap-northeast-1", "us-east-1", 1);
        fs::write(&path, drifted).unwrap();
        assert!(load_credential(&path, "2026-07-23T00:15:00Z".parse().unwrap()).is_err());
    }
}
