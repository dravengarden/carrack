//! Authenticated browser state stream backed by one hibernatable Durable Object.

#![cfg_attr(
    not(target_arch = "wasm32"),
    expect(
        dead_code,
        reason = "Durable Object callbacks are instantiated only by the Workers runtime"
    )
)]

use std::cell::{Cell, RefCell};
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use worker::{
    DurableObject, Env, Method, Request, Response, Result, State, WebSocket,
    WebSocketIncomingMessage, WebSocketPair,
};

use crate::browser_session;
use crate::browser_snapshot::{
    BrowserProjectionIdentity, authenticate_identity, finalize_for_identity, load_core,
};
use crate::http::error_response;

const BINDING: &str = "BROWSER_STATE_STREAM";
const PROTOCOL: &str = "carrack.browser.v1";
const STREAM_NAME: &str = "control-plane";
const REFRESH_INTERVAL: Duration = Duration::from_secs(4);
const CORE_CACHE_TTL_MS: u64 = 2_500;
const SESSION_RECHECK_MS: u64 = 30_000;
const ACCESS_RECONNECT_MS: u64 = 5 * 60_000;

#[derive(Clone, Debug, Deserialize, Serialize)]
struct Attachment {
    identity: BrowserProjectionIdentity,
    authenticated_at_ms: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientMessage {
    wire_version: u8,
    kind: String,
}

fn has_protocol(request: &Request) -> Result<bool> {
    Ok(request
        .headers()
        .get("sec-websocket-protocol")?
        .is_some_and(|value| value.split(',').any(|item| item.trim() == PROTOCOL)))
}

fn top_level_delta(previous: &Value, next: &Value) -> (Map<String, Value>, Vec<String>) {
    let Some(previous) = previous.as_object() else {
        return (next.as_object().cloned().unwrap_or_default(), Vec::new());
    };
    let Some(next) = next.as_object() else {
        return (Map::new(), Vec::new());
    };
    let changes = next
        .iter()
        .filter(|(key, value)| previous.get(*key) != Some(*value))
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    let removed = previous
        .keys()
        .filter(|key| !next.contains_key(*key))
        .cloned()
        .collect();
    (changes, removed)
}

fn update_frame(previous: &Value, next: &Value, sequence: u64, now_ms: u64) -> Value {
    let (changes, removed) = top_level_delta(previous, next);
    if changes.is_empty() && removed.is_empty() {
        json!({
            "wire_version": 1,
            "sequence": sequence,
            "kind": "heartbeat",
            "sent_at_ms": now_ms
        })
    } else {
        json!({
            "wire_version": 1,
            "sequence": sequence,
            "kind": "delta",
            "sent_at_ms": now_ms,
            "body": { "changes": changes, "removed": removed }
        })
    }
}

fn identity_header(identity: &BrowserProjectionIdentity) -> Result<String> {
    serde_json::to_vec(identity)
        .map(|encoded| URL_SAFE_NO_PAD.encode(encoded))
        .map_err(|error| worker::Error::RustError(error.to_string()))
}

fn decode_identity(value: &str) -> Option<BrowserProjectionIdentity> {
    let bytes = URL_SAFE_NO_PAD.decode(value).ok()?;
    (bytes.len() <= 1_024)
        .then(|| serde_json::from_slice(&bytes).ok())
        .flatten()
}

/// Authenticate a browser WebSocket upgrade and proxy it to the state-stream Durable Object.
pub async fn connect(request: &Request, env: &Env, now_ms: u64) -> Result<Response> {
    if request.method() != Method::Get
        || request
            .headers()
            .get("upgrade")?
            .is_none_or(|value| !value.eq_ignore_ascii_case("websocket"))
        || !has_protocol(request)?
    {
        return error_response(
            "invalid_websocket_upgrade",
            "A Carrack browser WebSocket upgrade is required",
            426,
        );
    }
    let database = env.d1("CONTROL_DB")?;
    let Some(identity) = authenticate_identity(request, env, &database, now_ms).await? else {
        return error_response(
            "browser_authentication_required",
            "Carrack session or Cloudflare Access is required",
            401,
        );
    };
    let namespace = env.durable_object(BINDING)?;
    let stub = namespace.get_by_name(STREAM_NAME)?;
    let mut internal = Request::new("https://browser-state-stream.internal/connect", Method::Get)?;
    let headers = internal.headers_mut()?;
    headers.set("upgrade", "websocket")?;
    headers.set("sec-websocket-protocol", PROTOCOL)?;
    headers.set("x-carrack-browser-identity", &identity_header(&identity)?)?;
    headers.set("x-carrack-authenticated-at-ms", &now_ms.to_string())?;
    stub.fetch_with_request(internal).await
}

// The stream refreshes from an alarm after accepting each WebSocket. The bare
// attribute exports both the WebSocket callbacks and the alarm handler; the
// `websocket`-only form omits `alarm()` and makes `set_alarm()` fail at runtime.
#[cfg_attr(target_arch = "wasm32", worker::durable_object)]
pub struct BrowserStateStream {
    state: State,
    env: Env,
    last_core: RefCell<Option<Value>>,
    last_core_at_ms: Cell<u64>,
    sequence: Cell<u64>,
}

#[cfg(not(target_arch = "wasm32"))]
impl worker::has_durable_object_attribute for BrowserStateStream {}

impl BrowserStateStream {
    async fn schedule(&self) -> Result<()> {
        self.state.storage().set_alarm(REFRESH_INTERVAL).await
    }

    fn next_sequence(&self) -> u64 {
        let sequence = self.sequence.get().saturating_add(1);
        self.sequence.set(sequence);
        sequence
    }

    async fn send_snapshot(
        &self,
        websocket: &WebSocket,
        identity: &BrowserProjectionIdentity,
    ) -> Result<()> {
        let now_ms = worker::Date::now().as_millis();
        let cached = self.last_core.borrow().clone().filter(|_| {
            let cached_at = self.last_core_at_ms.get();
            cached_at > 0 && now_ms.saturating_sub(cached_at) < CORE_CACHE_TTL_MS
        });
        let core = if let Some(core) = cached {
            core
        } else {
            let loaded = load_core(&self.env.d1("CONTROL_DB")?, now_ms).await?;
            self.last_core.replace(Some(loaded.clone()));
            self.last_core_at_ms.set(now_ms);
            loaded
        };
        let snapshot = finalize_for_identity(core, identity)?;
        websocket.send(&json!({
            "wire_version": 1,
            "sequence": self.next_sequence(),
            "kind": "snapshot",
            "sent_at_ms": now_ms,
            "body": snapshot
        }))?;
        Ok(())
    }

    async fn broadcast_update(&self) -> Result<()> {
        let now_ms = worker::Date::now().as_millis();
        let database = self.env.d1("CONTROL_DB")?;
        let mut sockets = Vec::new();
        for socket in self.state.get_websockets() {
            let Some(mut attachment) = socket.deserialize_attachment::<Attachment>()? else {
                let _ = socket.close(Some(4401), Some("missing_identity"));
                continue;
            };
            let authentication_age = now_ms.saturating_sub(attachment.authenticated_at_ms);
            if let Some(session_id) = attachment.identity.session_id.as_deref() {
                if authentication_age >= SESSION_RECHECK_MS {
                    if !browser_session::session_is_active(&database, session_id, now_ms).await? {
                        let _ = socket.close(Some(4401), Some("session_expired"));
                        continue;
                    }
                    attachment.authenticated_at_ms = now_ms;
                    socket.serialize_attachment(&attachment)?;
                }
            } else if authentication_age >= ACCESS_RECONNECT_MS {
                let _ = socket.close(Some(4000), Some("reauthenticate"));
                continue;
            }
            sockets.push(socket);
        }
        if sockets.is_empty() {
            return Ok(());
        }
        let core = load_core(&database, now_ms).await?;
        let previous = self.last_core.borrow().clone();
        if let Some(previous) = previous {
            let frame = update_frame(&previous, &core, self.next_sequence(), now_ms);
            for socket in sockets {
                let _ = socket.send(&frame);
            }
        } else {
            for socket in sockets {
                let Some(attachment) = socket.deserialize_attachment::<Attachment>()? else {
                    continue;
                };
                let snapshot = finalize_for_identity(core.clone(), &attachment.identity)?;
                let _ = socket.send(&json!({
                    "wire_version": 1,
                    "sequence": self.next_sequence(),
                    "kind": "snapshot",
                    "sent_at_ms": now_ms,
                    "body": snapshot
                }));
            }
        }
        self.last_core.replace(Some(core));
        self.last_core_at_ms.set(now_ms);
        self.schedule().await
    }
}

impl DurableObject for BrowserStateStream {
    fn new(state: State, env: Env) -> Self {
        Self {
            state,
            env,
            last_core: RefCell::new(None),
            last_core_at_ms: Cell::new(0),
            sequence: Cell::new(0),
        }
    }

    async fn fetch(&self, request: Request) -> Result<Response> {
        if request.path() != "/connect"
            || request.method() != Method::Get
            || !has_protocol(&request)?
        {
            return Response::error("Not found", 404);
        }
        let identity = request
            .headers()
            .get("x-carrack-browser-identity")?
            .and_then(|value| decode_identity(&value))
            .ok_or_else(|| {
                worker::Error::RustError("invalid browser stream identity".to_owned())
            })?;
        let authenticated_at_ms = request
            .headers()
            .get("x-carrack-authenticated-at-ms")?
            .and_then(|value| value.parse::<u64>().ok())
            .ok_or_else(|| {
                worker::Error::RustError("invalid browser authentication time".to_owned())
            })?;
        let pair = WebSocketPair::new()?;
        pair.server.serialize_attachment(&Attachment {
            identity,
            authenticated_at_ms,
        })?;
        self.state
            .accept_websocket_with_tags(&pair.server, &["browser"]);
        // Do not race the upgrade response with the first application frame.
        // The browser requests its baseline after `open`; the alarm remains a
        // bounded recovery path for clients that cannot send immediately.
        self.schedule().await?;
        let mut response = Response::from_websocket(pair.client)?;
        response
            .headers_mut()
            .set("sec-websocket-protocol", PROTOCOL)?;
        Ok(response)
    }

    async fn alarm(&self) -> Result<Response> {
        if let Err(error) = self.broadcast_update().await {
            worker::console_error!("browser state stream alarm refresh failed: {error}");
            if !self.state.get_websockets().is_empty() {
                let _ = self.schedule().await;
            }
        }
        Response::ok("updated")
    }

    async fn websocket_message(
        &self,
        websocket: WebSocket,
        message: WebSocketIncomingMessage,
    ) -> Result<()> {
        let WebSocketIncomingMessage::String(text) = message else {
            websocket.close(Some(1003), Some("text_frames_required"))?;
            return Ok(());
        };
        let Ok(message) = serde_json::from_str::<ClientMessage>(&text) else {
            websocket.close(Some(1008), Some("invalid_envelope"))?;
            return Ok(());
        };
        if message.wire_version != 1 || message.kind != "sync" {
            websocket.close(Some(1008), Some("invalid_envelope"))?;
            return Ok(());
        }
        let Some(attachment) = websocket.deserialize_attachment::<Attachment>()? else {
            websocket.close(Some(1008), Some("missing_identity"))?;
            return Ok(());
        };
        if let Err(error) = self.send_snapshot(&websocket, &attachment.identity).await {
            worker::console_error!("browser state stream sync snapshot failed: {error}");
            let _ = websocket.close(Some(1011), Some("snapshot_load_failed"));
            return Ok(());
        }
        self.schedule().await
    }

    async fn websocket_close(
        &self,
        _websocket: WebSocket,
        _code: usize,
        _reason: String,
        _was_clean: bool,
    ) -> Result<()> {
        Ok(())
    }

    async fn websocket_error(&self, _websocket: WebSocket, _error: worker::Error) -> Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delta_contains_only_changed_and_removed_top_level_fields() {
        let previous = json!({ "a": 1, "b": [1], "removed": true });
        let next = json!({ "a": 1, "b": [1, 2], "added": "yes" });
        let (changes, removed) = top_level_delta(&previous, &next);
        assert_eq!(
            changes,
            Map::from_iter([
                ("added".to_owned(), json!("yes")),
                ("b".to_owned(), json!([1, 2])),
            ])
        );
        assert_eq!(removed, vec!["removed"]);
    }

    #[test]
    fn unchanged_projection_emits_a_bounded_heartbeat() {
        let projection = json!({ "a": 1 });
        assert_eq!(
            update_frame(&projection, &projection, 7, 1_800_000_000_000),
            json!({
                "wire_version": 1,
                "sequence": 7,
                "kind": "heartbeat",
                "sent_at_ms": 1_800_000_000_000_u64
            })
        );
    }

    #[test]
    fn identity_header_round_trips_without_exposing_plaintext() {
        let identity = BrowserProjectionIdentity {
            subject: "subject-1".to_owned(),
            email: Some("operator@example.com".to_owned()),
            can_mutate: true,
            session_id: Some("0123456789abcdef0123456789abcdef".to_owned()),
        };
        let encoded = identity_header(&identity).expect("encoded");
        assert!(!encoded.contains("operator@example.com"));
        assert_eq!(decode_identity(&encoded), Some(identity));
    }
}
