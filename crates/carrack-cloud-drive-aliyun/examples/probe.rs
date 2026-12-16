//! Temporary live probe: refresh once through the `OpenList` online issuer and
//! print only the redacted health observation. Never prints token material.
use carrack_cloud_drive_aliyun::{
    ADAPTER_KIND, AliyunAccessTokenSource, AliyunOAuthConfig, AliyunVaultTokenSource,
};
use carrack_cloud_drive_credentials::{CredentialIdentity, CredentialVault, VaultKey};
use std::path::PathBuf;
use std::sync::Arc;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let state = PathBuf::from(std::env::var("ALIYUN_STATE")?);
    let key_file = PathBuf::from(std::env::var("ALIYUN_KEY_FILE")?);
    let identity = CredentialIdentity::new(ADAPTER_KIND, "aliyun-primary", "canary-v1")?;
    let vault = Arc::new(CredentialVault::new(
        &state,
        VaultKey::read_systemd_credential(&key_file)?,
        identity,
    )?);
    let source = AliyunVaultTokenSource::new(
        vault,
        AliyunOAuthConfig::production("openlist-probe").with_openlist(),
    )?;
    let result = source.access_token("aliyun-primary").await;
    let health = source.health().await;
    println!("{}", serde_json::to_string_pretty(&health)?);
    match result {
        Ok(token) => {
            println!("refresh: ok (access token obtained; not printed)");
            drop(token);
        }
        Err(class) => {
            println!("refresh: failed with {class:?}");
            std::process::exit(1);
        }
    }
    Ok(())
}
