//! Hibernatable, non-authoritative executor WebSocket notification directory.

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use worker::{
    DurableObject, Env, Method, Request, Response, Result, State, WebSocket,
    WebSocketIncomingMessage, WebSocketPair,
};

use crate::executor_auth::{ExecutorAuthResult, verify_executor_request};
use crate::http::error_response;

const PROTOCOL: &str = "carrack.agent.v1";
const BINDING: &str = "AGENT_SOCKET";
const MAX_HINTS_PER_TICK: u64 = 32;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

fn value_u64(value: u64) -> Result<worker::wasm_bindgen::JsValue> {
    if value > MAX_D1_SAFE_INTEGER {
        return Err(worker::Error::RustError(
            "integer exceeds the D1 JavaScript safe-integer range".to_owned(),
        ));
    }
    let number = value
        .to_string()
        .parse::<f64>()
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    Ok(worker::wasm_bindgen::JsValue::from_f64(number))
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(
    not(target_arch = "wasm32"),
    expect(
        dead_code,
        reason = "instantiated by the Workers Durable Object runtime"
    )
)]
struct Attachment {
    agent_id: String,
    agent_generation: u64,
    connection_id: String,
    wire_version: u8,
    authenticated_at_ms: u64,
}

#[derive(Serialize)]
#[cfg_attr(
    not(target_arch = "wasm32"),
    expect(
        dead_code,
        reason = "instantiated by the Workers Durable Object runtime"
    )
)]
struct Hello<'a> {
    wire_version: u8,
    message_id: &'a str,
    kind: &'static str,
    sent_at_ms: u64,
    agent_id: &'a str,
    agent_generation: u64,
    body: HelloBody,
}

#[derive(Serialize)]
#[cfg_attr(
    not(target_arch = "wasm32"),
    expect(
        dead_code,
        reason = "instantiated by the Workers Durable Object runtime"
    )
)]
struct HelloBody {
    authoritative_transport: &'static str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(
    not(target_arch = "wasm32"),
    expect(
        dead_code,
        reason = "instantiated by the Workers Durable Object runtime"
    )
)]
struct Resume {
    wire_version: u8,
    kind: String,
    last_accepted_sequence: u64,
    last_completed_sequence: u64,
}

#[derive(Deserialize)]
struct PendingHint {
    executor_id: String,
    executor_generation: u64,
    through_sequence: u64,
}

#[derive(Serialize)]
#[cfg_attr(
    not(target_arch = "wasm32"),
    expect(
        dead_code,
        reason = "instantiated by the Workers Durable Object runtime"
    )
)]
struct CommandsAvailable<'a> {
    wire_version: u8,
    message_id: String,
    kind: &'static str,
    sent_at_ms: u64,
    agent_id: &'a str,
    agent_generation: u64,
    body: CommandsAvailableBody,
}

#[derive(Serialize)]
#[cfg_attr(
    not(target_arch = "wasm32"),
    expect(
        dead_code,
        reason = "instantiated by the Workers Durable Object runtime"
    )
)]
struct CommandsAvailableBody {
    through_sequence: u64,
}

fn socket_name(secret: &str, executor_id: &str) -> String {
    hex::encode(Sha256::digest(format!(
        "carrack-agent-socket-v1\n{secret}\n{executor_id}"
    )))
}

fn connection_id(executor_id: &str, generation: u64, now_ms: u64, signature: &str) -> String {
    let digest = hex::encode(Sha256::digest(format!(
        "carrack-agent-connection-v1\n{executor_id}\n{generation}\n{now_ms}\n{signature}"
    )));
    format!("connection_{}", &digest[..40])
}

fn has_protocol(request: &Request) -> Result<bool> {
    Ok(request
        .headers()
        .get("sec-websocket-protocol")?
        .is_some_and(|value| value.split(',').any(|item| item.trim() == PROTOCOL)))
}

/// Authenticate an executor upgrade and proxy it to its isolated Durable Object.
pub async fn connect(
    request: &mut Request,
    env: &Env,
    database: &worker::d1::D1Database,
    executor_id: &str,
    now_ms: u64,
) -> Result<Response> {
    if request.method() != Method::Get
        || request
            .headers()
            .get("upgrade")?
            .is_none_or(|value| !value.eq_ignore_ascii_case("websocket"))
        || !has_protocol(request)?
    {
        return error_response(
            "invalid_websocket_upgrade",
            "A Carrack WebSocket upgrade is required",
            426,
        );
    }
    let signature = request
        .headers()
        .get("carrack-signature")?
        .unwrap_or_default();
    let auth = verify_executor_request(request, database, now_ms).await?;
    let ExecutorAuthResult::Authenticated(auth) = auth else {
        return error_response("unauthorized", "Valid executor signature required", 401);
    };
    if auth.executor_id != executor_id || !auth.body.is_empty() {
        return error_response(
            "executor_identity_mismatch",
            "Signed executor does not own this socket",
            403,
        );
    }
    let secret = env.secret("ENROLLMENT_DERIVATION_KEY")?.to_string();
    let namespace = env.durable_object(BINDING)?;
    let stub = namespace.get_by_name(&socket_name(&secret, executor_id))?;
    let mut internal = Request::new("https://agent-socket.internal/connect", Method::Get)?;
    let headers = internal.headers_mut()?;
    headers.set("upgrade", "websocket")?;
    headers.set("sec-websocket-protocol", PROTOCOL)?;
    headers.set("x-carrack-agent-id", executor_id)?;
    headers.set(
        "x-carrack-agent-generation",
        &auth.executor_generation.to_string(),
    )?;
    headers.set(
        "x-carrack-connection-id",
        &connection_id(executor_id, auth.executor_generation, now_ms, &signature),
    )?;
    headers.set("x-carrack-authenticated-at-ms", &now_ms.to_string())?;
    stub.fetch_with_request(internal).await
}

pub(crate) const PENDING_HINTS_SQL: &str = "SELECT executor_id, executor_generation,
            MAX(sequence) AS through_sequence
       FROM agent_commands
      WHERE state IN ('queued', 'delivered')
        AND not_before_ms <= ?1 AND expires_at_ms > ?1
      GROUP BY executor_id, executor_generation
      ORDER BY executor_id
      LIMIT ?2";

/// Send bounded, coalescible wake-up hints for pending D1 command sequences.
pub async fn notify_pending(
    database: &worker::d1::D1Database,
    env: &Env,
    now_ms: u64,
) -> Result<u64> {
    let hints = database
        .prepare(PENDING_HINTS_SQL)
        .bind(&[value_u64(now_ms)?, value_u64(MAX_HINTS_PER_TICK)?])?
        .all()
        .await?
        .results::<PendingHint>()?;
    let secret = env.secret("ENROLLMENT_DERIVATION_KEY")?.to_string();
    let namespace = env.durable_object(BINDING)?;
    for hint in &hints {
        let stub = namespace.get_by_name(&socket_name(&secret, &hint.executor_id))?;
        let mut request = Request::new("https://agent-socket.internal/notify", Method::Post)?;
        let headers = request.headers_mut()?;
        headers.set("x-carrack-agent-id", &hint.executor_id)?;
        headers.set(
            "x-carrack-agent-generation",
            &hint.executor_generation.to_string(),
        )?;
        headers.set(
            "x-carrack-through-sequence",
            &hint.through_sequence.to_string(),
        )?;
        headers.set("x-carrack-sent-at-ms", &now_ms.to_string())?;
        let _ = stub.fetch_with_request(request).await?;
    }
    Ok(hints.len() as u64)
}

/// Close every socket authenticated as one revoked executor generation.
pub async fn revoke_generation(
    env: &Env,
    executor_id: &str,
    executor_generation: u64,
) -> Result<()> {
    let secret = env.secret("ENROLLMENT_DERIVATION_KEY")?.to_string();
    let namespace = env.durable_object(BINDING)?;
    let stub = namespace.get_by_name(&socket_name(&secret, executor_id))?;
    let mut request = Request::new("https://agent-socket.internal/revoke", Method::Post)?;
    let headers = request.headers_mut()?;
    headers.set("x-carrack-agent-id", executor_id)?;
    headers.set(
        "x-carrack-agent-generation",
        &executor_generation.to_string(),
    )?;
    let response = stub.fetch_with_request(request).await?;
    if response.status_code() != 200 {
        return Err(worker::Error::RustError(
            "agent socket revocation failed".to_owned(),
        ));
    }
    Ok(())
}

/// One hibernatable connection directory per executor.
#[cfg_attr(target_arch = "wasm32", worker::durable_object(websocket))]
#[cfg_attr(
    not(target_arch = "wasm32"),
    expect(
        dead_code,
        reason = "instantiated by the Workers Durable Object runtime"
    )
)]
pub struct AgentSocket {
    state: State,
    env: Env,
}

#[cfg(not(target_arch = "wasm32"))]
impl worker::has_durable_object_attribute for AgentSocket {}

impl DurableObject for AgentSocket {
    fn new(state: State, env: Env) -> Self {
        Self { state, env }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "the two closed internal DO operations keep their validation and socket effects visible"
    )]
    async fn fetch(&self, request: Request) -> Result<Response> {
        if request.path() == "/revoke" && request.method() == Method::Post {
            let headers = request.headers();
            let agent_id = headers
                .get("x-carrack-agent-id")?
                .ok_or_else(|| worker::Error::RustError("missing agent identity".to_owned()))?;
            let agent_generation = headers
                .get("x-carrack-agent-generation")?
                .and_then(|value| value.parse::<u64>().ok())
                .ok_or_else(|| worker::Error::RustError("invalid agent generation".to_owned()))?;
            for socket in self.state.get_websockets() {
                let Some(attachment) = socket.deserialize_attachment::<Attachment>()? else {
                    continue;
                };
                if attachment.agent_id == agent_id
                    && attachment.agent_generation == agent_generation
                {
                    let _ = socket.close(Some(4003), Some("identity_revoked"));
                }
            }
            return Response::ok("revoked");
        }
        if request.path() == "/notify" && request.method() == Method::Post {
            let headers = request.headers();
            let agent_id = headers
                .get("x-carrack-agent-id")?
                .ok_or_else(|| worker::Error::RustError("missing agent identity".to_owned()))?;
            let agent_generation = headers
                .get("x-carrack-agent-generation")?
                .and_then(|value| value.parse::<u64>().ok())
                .ok_or_else(|| worker::Error::RustError("invalid agent generation".to_owned()))?;
            let through_sequence = headers
                .get("x-carrack-through-sequence")?
                .and_then(|value| value.parse::<u64>().ok())
                .ok_or_else(|| worker::Error::RustError("invalid command sequence".to_owned()))?;
            let sent_at_ms = headers
                .get("x-carrack-sent-at-ms")?
                .and_then(|value| value.parse::<u64>().ok())
                .ok_or_else(|| worker::Error::RustError("invalid hint time".to_owned()))?;
            let message_id = format!("commands_{agent_generation}_{through_sequence}");
            for socket in self.state.get_websockets_with_tag("canonical") {
                let Some(attachment) = socket.deserialize_attachment::<Attachment>()? else {
                    continue;
                };
                if attachment.agent_id == agent_id
                    && attachment.agent_generation == agent_generation
                {
                    let _ = socket.send(&CommandsAvailable {
                        wire_version: 1,
                        message_id: message_id.clone(),
                        kind: "commands_available",
                        sent_at_ms,
                        agent_id: &agent_id,
                        agent_generation,
                        body: CommandsAvailableBody { through_sequence },
                    });
                }
            }
            return Response::ok("notified");
        }
        if request.path() != "/connect"
            || request.method() != Method::Get
            || !has_protocol(&request)?
        {
            return Response::error("Not found", 404);
        }
        let headers = request.headers();
        let agent_id = headers
            .get("x-carrack-agent-id")?
            .ok_or_else(|| worker::Error::RustError("missing agent identity".to_owned()))?;
        let agent_generation = headers
            .get("x-carrack-agent-generation")?
            .and_then(|value| value.parse::<u64>().ok())
            .ok_or_else(|| worker::Error::RustError("invalid agent generation".to_owned()))?;
        let connection_id = headers
            .get("x-carrack-connection-id")?
            .ok_or_else(|| worker::Error::RustError("missing connection identity".to_owned()))?;
        let authenticated_at_ms = headers
            .get("x-carrack-authenticated-at-ms")?
            .and_then(|value| value.parse::<u64>().ok())
            .ok_or_else(|| worker::Error::RustError("invalid authentication time".to_owned()))?;
        for existing in self.state.get_websockets() {
            if let Some(previous) = existing.deserialize_attachment::<Attachment>()? {
                let _ = existing.send(&serde_json::json!({
                    "wire_version": 1,
                    "message_id": connection_id,
                    "kind": "connection_replaced",
                    "sent_at_ms": authenticated_at_ms,
                    "agent_id": previous.agent_id,
                    "agent_generation": previous.agent_generation,
                    "body": {}
                }));
            }
            let _ = existing.close(Some(4001), Some("connection_replaced"));
        }
        let pair = WebSocketPair::new()?;
        let attachment = Attachment {
            agent_id,
            agent_generation,
            connection_id,
            wire_version: 1,
            authenticated_at_ms,
        };
        pair.server.serialize_attachment(&attachment)?;
        self.state
            .accept_websocket_with_tags(&pair.server, &["canonical"]);
        pair.server.send(&Hello {
            wire_version: 1,
            message_id: &attachment.connection_id,
            kind: "hello",
            sent_at_ms: authenticated_at_ms,
            agent_id: &attachment.agent_id,
            agent_generation,
            body: HelloBody {
                authoritative_transport: "https",
            },
        })?;
        let mut response = Response::from_websocket(pair.client)?;
        response
            .headers_mut()
            .set("sec-websocket-protocol", PROTOCOL)?;
        let database = self.env.d1("CONTROL_DB")?;
        database
            .batch(vec![
                database
                    .prepare(
                        "UPDATE executor_connections
                            SET disconnected_at_ms = ?1,
                                disconnect_reason = 'connection_replaced',
                                last_observed_at_ms = ?1
                          WHERE executor_id = ?2
                            AND disconnected_at_ms IS NULL",
                    )
                    .bind(&[
                        value_u64(authenticated_at_ms)?,
                        worker::wasm_bindgen::JsValue::from_str(&attachment.agent_id),
                    ])?,
                database
                    .prepare(
                        "INSERT INTO executor_connections
                            (connection_id, executor_id, executor_generation,
                             authenticated_by, connected_at_ms, disconnected_at_ms,
                             disconnect_reason, last_observed_at_ms)
                         VALUES (?1, ?2, ?3, 'generation_key', ?4, NULL, NULL, ?4)",
                    )
                    .bind(&[
                        worker::wasm_bindgen::JsValue::from_str(&attachment.connection_id),
                        worker::wasm_bindgen::JsValue::from_str(&attachment.agent_id),
                        value_u64(attachment.agent_generation)?,
                        value_u64(authenticated_at_ms)?,
                    ])?,
            ])
            .await?;
        Ok(response)
    }

    async fn websocket_message(
        &self,
        websocket: WebSocket,
        message: WebSocketIncomingMessage,
    ) -> Result<()> {
        let text = match message {
            WebSocketIncomingMessage::String(text) => text,
            WebSocketIncomingMessage::Binary(_) => {
                websocket.close(Some(1003), Some("text_frames_required"))?;
                return Ok(());
            }
        };
        let Ok(resume) = serde_json::from_str::<Resume>(&text) else {
            websocket.close(Some(1008), Some("invalid_envelope"))?;
            return Ok(());
        };
        if resume.wire_version != 1
            || resume.kind != "resume"
            || resume.last_completed_sequence > resume.last_accepted_sequence
        {
            websocket.close(Some(1008), Some("invalid_resume"))?;
            return Ok(());
        }
        if let Some(attachment) = websocket.deserialize_attachment::<Attachment>()? {
            self.env
                .d1("CONTROL_DB")?
                .prepare(
                    "UPDATE executor_connections SET last_observed_at_ms = ?1
                      WHERE connection_id = ?2 AND disconnected_at_ms IS NULL",
                )
                .bind(&[
                    value_u64(worker::Date::now().as_millis())?,
                    worker::wasm_bindgen::JsValue::from_str(&attachment.connection_id),
                ])?
                .run()
                .await?;
        }
        Ok(())
    }

    async fn websocket_close(
        &self,
        websocket: WebSocket,
        _code: usize,
        _reason: String,
        _was_clean: bool,
    ) -> Result<()> {
        self.record_disconnect(&websocket, "websocket_closed")
            .await?;
        Ok(())
    }

    async fn websocket_error(&self, websocket: WebSocket, _error: worker::Error) -> Result<()> {
        self.record_disconnect(&websocket, "websocket_error")
            .await?;
        Ok(())
    }
}

impl AgentSocket {
    #[cfg_attr(
        not(target_arch = "wasm32"),
        expect(
            dead_code,
            reason = "called by Durable Object WebSocket callbacks in Workers"
        )
    )]
    async fn record_disconnect(&self, websocket: &WebSocket, reason: &str) -> Result<()> {
        let Some(attachment) = websocket.deserialize_attachment::<Attachment>()? else {
            return Ok(());
        };
        let now_ms = worker::Date::now().as_millis();
        self.env
            .d1("CONTROL_DB")?
            .prepare(
                "UPDATE executor_connections
                    SET disconnected_at_ms = ?1, disconnect_reason = ?2,
                        last_observed_at_ms = ?1
                  WHERE connection_id = ?3 AND disconnected_at_ms IS NULL",
            )
            .bind(&[
                value_u64(now_ms)?,
                worker::wasm_bindgen::JsValue::from_str(reason),
                worker::wasm_bindgen::JsValue::from_str(&attachment.connection_id),
            ])?
            .run()
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directory_name_is_secret_and_executor_bound() {
        assert_eq!(socket_name("secret", "hawk"), socket_name("secret", "hawk"));
        assert_ne!(
            socket_name("secret", "hawk"),
            socket_name("secret", "tokyo")
        );
        assert_ne!(socket_name("secret", "hawk"), socket_name("other", "hawk"));
    }
}
