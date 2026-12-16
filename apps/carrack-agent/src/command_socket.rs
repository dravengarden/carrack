//! Non-authoritative WebSocket wake-up hints for the durable HTTPS command loop.

use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use futures_util::{SinkExt as _, StreamExt as _};
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, watch};
use tokio_tungstenite::{
    connect_async,
    tungstenite::{
        Message,
        client::IntoClientRequest as _,
        http::{HeaderValue, header},
    },
};

use crate::{SignedHttpClient, command_inbox::CommandProgress};

const PROTOCOL: &str = "carrack.agent.v1";
const MAX_BACKOFF_SECONDS: u64 = 30;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerEnvelope {
    wire_version: u8,
    message_id: String,
    kind: String,
    sent_at_ms: u64,
    agent_id: String,
    agent_generation: u64,
    body: serde_json::Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HelloBody {
    authoritative_transport: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CommandsAvailableBody {
    through_sequence: u64,
}

#[derive(Serialize)]
struct Resume {
    wire_version: u8,
    kind: &'static str,
    last_accepted_sequence: u64,
    last_completed_sequence: u64,
}

fn validate_common(
    envelope: &ServerEnvelope,
    executor_id: &str,
    executor_generation: u64,
) -> Result<()> {
    if envelope.wire_version != 1
        || envelope.message_id.is_empty()
        || envelope.message_id.len() > 128
        || envelope.sent_at_ms == 0
        || envelope.agent_id != executor_id
        || envelope.agent_generation != executor_generation
    {
        bail!("WebSocket envelope identity mismatch");
    }
    Ok(())
}

async fn connect_once(
    client: &SignedHttpClient,
    executor_id: &str,
    executor_generation: u64,
    wake: &mpsc::Sender<()>,
    progress: CommandProgress,
) -> Result<()> {
    let path = format!("/api/v1/agents/{executor_id}/connect");
    let (url, signed) = client.websocket_upgrade(&path)?;
    let mut request = url.as_str().into_client_request()?;
    let headers = request.headers_mut();
    headers.insert(
        header::SEC_WEBSOCKET_PROTOCOL,
        HeaderValue::from_static(PROTOCOL),
    );
    for (name, value) in [
        ("carrack-executor-id", signed.executor_id),
        (
            "carrack-executor-generation",
            signed.executor_generation.to_string(),
        ),
        ("carrack-timestamp", signed.timestamp_ms.to_string()),
        ("carrack-nonce", signed.nonce),
        ("carrack-body-sha256", signed.body_sha256_hex),
        ("carrack-signature", signed.signature_base64url),
    ] {
        headers.insert(
            name,
            HeaderValue::from_str(&value).context("invalid signed WebSocket header")?,
        );
    }
    let (mut socket, response) = connect_async(request).await?;
    if response
        .headers()
        .get(header::SEC_WEBSOCKET_PROTOCOL)
        .and_then(|value| value.to_str().ok())
        != Some(PROTOCOL)
    {
        bail!("control plane selected an invalid WebSocket protocol");
    }
    let hello = tokio::time::timeout(Duration::from_secs(10), socket.next())
        .await
        .context("timed out waiting for WebSocket hello")?
        .context("WebSocket closed before hello")??;
    let Message::Text(hello) = hello else {
        bail!("WebSocket hello must be text");
    };
    let hello = serde_json::from_str::<ServerEnvelope>(&hello)?;
    validate_common(&hello, executor_id, executor_generation)?;
    if hello.kind != "hello"
        || serde_json::from_value::<HelloBody>(hello.body)?.authoritative_transport != "https"
    {
        bail!("invalid WebSocket hello");
    }
    socket
        .send(Message::Text(serde_json::to_string(&Resume {
            wire_version: 1,
            kind: "resume",
            last_accepted_sequence: progress.last_accepted_sequence,
            last_completed_sequence: progress.last_completed_sequence,
        })?))
        .await?;
    while let Some(message) = socket.next().await {
        match message? {
            Message::Text(text) => {
                let envelope = serde_json::from_str::<ServerEnvelope>(&text)?;
                validate_common(&envelope, executor_id, executor_generation)?;
                match envelope.kind.as_str() {
                    "commands_available" => {
                        let body = serde_json::from_value::<CommandsAvailableBody>(envelope.body)?;
                        if body.through_sequence == 0 {
                            bail!("invalid command hint sequence");
                        }
                        let _ = wake.try_send(());
                    }
                    "connection_replaced" => return Ok(()),
                    _ => bail!("unsupported WebSocket envelope"),
                }
            }
            Message::Close(_) => return Ok(()),
            Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => {}
            Message::Binary(_) => bail!("binary WebSocket frame is not supported"),
        }
    }
    Ok(())
}

/// Maintain a reconnecting hint channel until the command loop shuts down.
pub async fn run(
    client: SignedHttpClient,
    executor_id: String,
    executor_generation: u64,
    wake: mpsc::Sender<()>,
    progress: watch::Receiver<CommandProgress>,
) {
    let mut backoff_seconds = 1;
    while !wake.is_closed() {
        let durable_progress = *progress.borrow();
        match connect_once(
            &client,
            &executor_id,
            executor_generation,
            &wake,
            durable_progress,
        )
        .await
        {
            Ok(()) => backoff_seconds = 1,
            Err(error) => {
                eprintln!("command_socket_reconnect error={error}");
                tokio::time::sleep(Duration::from_secs(backoff_seconds)).await;
                backoff_seconds = (backoff_seconds * 2).min(MAX_BACKOFF_SECONDS);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn common_envelope_is_generation_bound() {
        let envelope = ServerEnvelope {
            wire_version: 1,
            message_id: "commands_1_7".to_owned(),
            kind: "commands_available".to_owned(),
            sent_at_ms: 1,
            agent_id: "hawk".to_owned(),
            agent_generation: 1,
            body: serde_json::json!({"through_sequence": 7}),
        };
        validate_common(&envelope, "hawk", 1).unwrap();
        assert!(validate_common(&envelope, "hawk", 2).is_err());
        assert!(validate_common(&envelope, "tokyo", 1).is_err());
    }
}
