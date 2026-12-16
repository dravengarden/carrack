//! Local runtime-parity signer; private key material never leaves its file.

use std::{env, path::Path};

use anyhow::{Context as _, bail};
use carrack_agent::ExecutorPrivateKey;
use serde_json::json;

fn main() -> anyhow::Result<()> {
    let arguments = env::args().skip(1).collect::<Vec<_>>();
    match arguments.as_slice() {
        [command, key_path] if command == "init" => {
            let key = ExecutorPrivateKey::load_or_generate(Path::new(key_path))
                .context("initialize parity key")?;
            println!(
                "{}",
                json!({"public_key_spki_base64": key.public_key_spki_base64()?})
            );
        }
        [command, key_path, method, path, body] if command == "sign" => {
            let signer = ExecutorPrivateKey::load(Path::new(key_path))?
                .signer("runtime-executor".to_owned(), 1)?;
            print_signed(&signer, method, path, body)?;
        }
        [command, key_path, executor_id, method, path, body] if command == "sign-as" => {
            let signer =
                ExecutorPrivateKey::load(Path::new(key_path))?.signer(executor_id.clone(), 1)?;
            print_signed(&signer, method, path, body)?;
        }
        [
            command,
            key_path,
            executor_id,
            generation,
            boot_epoch,
            seq,
            timestamp_ms,
            method,
            path,
            body,
        ] if command == "sign-v2" => {
            let generation: u64 = generation.parse().context("parse generation")?;
            let boot_epoch: u64 = boot_epoch.parse().context("parse boot_epoch")?;
            let seq: u64 = seq.parse().context("parse seq")?;
            let timestamp_ms: u64 = timestamp_ms.parse().context("parse timestamp_ms")?;
            let signer = ExecutorPrivateKey::load(Path::new(key_path))?
                .signer(executor_id.clone(), generation)?;
            let signed_request =
                signer.sign_v2(boot_epoch, seq, timestamp_ms, method, path, body.as_bytes())?;
            println!(
                "{}",
                json!({
                    "carrack-executor-id": signed_request.executor_id,
                    "carrack-executor-generation": signed_request.executor_generation,
                    "carrack-boot-epoch": signed_request.boot_epoch,
                    "carrack-seq": signed_request.seq,
                    "carrack-timestamp": signed_request.timestamp_ms,
                    "carrack-body-sha256": signed_request.body_sha256_hex,
                    "carrack-signature": signed_request.signature_base64url
                })
            );
        }
        _ => bail!(
            "usage: runtime-sign <init KEY | sign KEY METHOD PATH BODY | sign-as KEY EXECUTOR_ID METHOD PATH BODY | sign-v2 KEY EXECUTOR_ID GEN BOOT_EPOCH SEQ TS_MS METHOD PATH BODY>"
        ),
    }
    Ok(())
}

fn print_signed(
    signer: &carrack_agent::ExecutorSigner,
    method: &str,
    path: &str,
    body: &str,
) -> anyhow::Result<()> {
    let signed_request = signer.sign(method, path, body.as_bytes())?;
    println!(
        "{}",
        json!({
            "carrack-executor-id": signed_request.executor_id,
            "carrack-executor-generation": signed_request.executor_generation,
            "carrack-timestamp": signed_request.timestamp_ms,
            "carrack-nonce": signed_request.nonce,
            "carrack-body-sha256": signed_request.body_sha256_hex,
            "carrack-signature": signed_request.signature_base64url
        })
    );
    Ok(())
}
