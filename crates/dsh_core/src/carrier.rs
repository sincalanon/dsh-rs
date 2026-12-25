//! Pluggable transport under [`DshRpc`] and [`DshMux`].
//!
//! A [`Carrier`] moves two kinds of traffic to one Host:
//! * unary Typert Remote calls (`endpoint` + named wire `args`, answered with
//!   `{ok, value | error}`), and
//! * physical links ([`MuxLink`]) that multiplex logical streams with the
//!   `open / item / end / error / cancel` frame vocabulary of
//!   `/api/remote.mux`, including the Gateway-internal `$events` stream.
//!
//! [`DshMux`] owns everything above a single link: the `$events` ready
//! handshake, connection generations, reconnect backoff, reopening streams
//! (resync) and pending approval bookkeeping. A carrier only has to deliver
//! frames for one link and report when that link is gone.
//!
//! [`HttpCarrier`] is the default (`POST /api/<endpoint>` +
//! `/api/remote.mux` over a [`DshConnection`]); `dsh_remote` adds an
//! end-to-end encrypted tunnel carrier.

use crate::connection::DshConnection;
use crate::error::{DshError, DshResult};
use crate::json::{as_string, try_decode_json, uuid_v4};
use crate::rpc::{http_rpc_status_message, read_rpc_envelope, RpcResult};
use async_trait::async_trait;
use futures_util::{SinkExt, StreamExt};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;

pub const REMOTE_MUX_PATH: &str = "/api/remote.mux";
pub const HOST_EVENTS_ENDPOINT: &str = "$events";

/// Downlink callback: `{type: item, streamId, value}`, `{type: end, streamId}`
/// or `{type: error, streamId, error: {code, message, details}}`.
pub type FrameHandler = Arc<dyn Fn(Value) + Send + Sync>;
/// Link-loss callback. `cause`, when set, becomes `DshMux::last_error`
/// (for example a [`DshError::Protocol`] behind the loss).
pub type LossHandler = Arc<dyn Fn(DshError, Option<DshError>) + Send + Sync>;

/// One physical link carrying logical streams (a WebSocket, or one
/// authenticated tunnel connection).
#[async_trait]
pub trait MuxLink: Send + Sync {
    /// Starts delivery. `on_lost` fires at most once, when the link dies on
    /// its own; it does not fire for a [`close`](Self::close) the mux
    /// requested (it may, and the mux ignores it).
    fn start(&self, on_frame: FrameHandler, on_lost: LossHandler);

    /// Opens logical stream `stream_id`. `payload` is `{args: {...}}`. A
    /// refusal is reported as an `error` frame for `stream_id`, never thrown.
    fn open(&self, stream_id: &str, endpoint: &str, payload: &Value);

    /// Uplink item; only called when [`Carrier::supports_uplink`].
    fn send_item(&self, stream_id: &str, value: &Value);

    /// Uplink half-close; only called when [`Carrier::supports_uplink`].
    fn end_uplink(&self, stream_id: &str);

    /// Asks the Host to stop `stream_id`; late frames for it are ignored.
    fn cancel(&self, stream_id: &str);

    /// Closes the link. Codes follow WebSocket conventions (1000 normal,
    /// 4000+ client-defined) and are informational for non-WebSocket links.
    async fn close(&self, code: u16, reason: &str);
}

/// Transport for one Host. Implementations must be safe to call concurrently;
/// [`DshMux`] calls [`open_link`](Self::open_link) again after every link loss.
#[async_trait]
pub trait Carrier: Send + Sync {
    /// Short label for diagnostics (`http`, `remote-relay`, ...).
    fn kind(&self) -> &str;

    /// Release identity freshly associated with the current authenticated
    /// link, if this transport has one. Unknown/disconnected transports
    /// return `None`.
    fn host_version(&self) -> Option<String> {
        None
    }

    /// Whether logical streams accept uplink items and half-close
    /// ([`MuxStream::send`], [`MuxStream::end_uplink`]).
    fn supports_uplink(&self) -> bool {
        true
    }

    /// Whether the carrier can reach `endpoint` at all. The local Host serves
    /// every registered endpoint; a remote tunnel only serves a fixed
    /// allow-list. Calls to a refused endpoint resolve to an [`RpcResult::Err`]
    /// with code `METHOD_NOT_ALLOWED` instead of throwing.
    fn allows_endpoint(&self, _endpoint: &str) -> bool {
        true
    }

    /// Optional features the far end announced on this link
    /// (ds-harness-remote's encrypted capability probe). `None` when the
    /// carrier has no such probe: [`allows_endpoint`](Self::allows_endpoint)
    /// alone decides.
    fn peer_capabilities(&self) -> Option<std::collections::HashSet<String>> {
        None
    }

    /// One unary call. Host failures come back as [`RpcResult::Err`]; carrier
    /// failures throw ([`DshError::Http`], [`DshError::Transport`],
    /// [`DshError::Protocol`], [`DshError::CarrierRefused`]).
    async fn call(
        &self,
        endpoint: &str,
        args: serde_json::Map<String, Value>,
        timeout: Option<Duration>,
    ) -> DshResult<RpcResult>;

    /// Opens a fresh physical link for [`DshMux`].
    ///
    /// Throw [`DshError::Http`] 401/403 or [`DshError::CarrierRefused`] when a
    /// retry cannot succeed without user action (the mux then stops in
    /// [`ConnectionState::Unauthorized`]); throw any other [`DshError`] for
    /// transient failures (the mux backs off and retries).
    async fn open_link(&self, options: &MuxOptions) -> DshResult<Arc<dyn MuxLink>>;

    /// Releases sockets and clients. Idempotent.
    async fn close(&self);
}

/// Tuning knobs for [`DshMux`], mirroring the Dart `MuxOptions`.
#[derive(Debug, Clone)]
pub struct MuxOptions {
    /// Deadline for the `ready` item after the socket opens (Host default 15 s).
    pub ready_timeout: Duration,
    /// Client ping cadence on non-loopback or forwarded WebSocket links; a
    /// missing pong closes the socket (dead-link detection). Tunnel carriers
    /// run their own health checks.
    pub ping_interval: Option<Duration>,
    /// Client ping cadence on direct loopback links (`127.0.0.1` / `::1` /
    /// `localhost` without a forwarded [`DshConnection` host header]).
    pub loopback_ping_interval: Option<Duration>,
    /// Backoff caps per attempt (50-100 % jitter), the last one repeats.
    pub retry_caps: Vec<Duration>,
    pub auto_reconnect: bool,
}

impl Default for MuxOptions {
    fn default() -> Self {
        MuxOptions {
            ready_timeout: Duration::from_secs(15),
            ping_interval: Some(Duration::from_secs(15)),
            loopback_ping_interval: None,
            retry_caps: vec![
                Duration::from_millis(500),
                Duration::from_secs(1),
                Duration::from_secs(2),
                Duration::from_secs(4),
                Duration::from_secs(8),
                Duration::from_secs(10),
            ],
            auto_reconnect: true,
        }
    }
}

/// The default carrier: unary `POST /api/<endpoint>` and the
/// `/api/remote.mux` WebSocket of a local (or tunnelled) `dsh web`.
pub struct HttpCarrier {
    connection: Arc<DshConnection>,
}

impl HttpCarrier {
    pub fn new(connection: Arc<DshConnection>) -> Self {
        HttpCarrier { connection }
    }

    pub fn connection(&self) -> &Arc<DshConnection> {
        &self.connection
    }
}

#[async_trait]
impl Carrier for HttpCarrier {
    fn kind(&self) -> &str {
        "http"
    }

    async fn call(
        &self,
        endpoint: &str,
        args: serde_json::Map<String, Value>,
        timeout: Option<Duration>,
    ) -> DshResult<RpcResult> {
        let rpc_id = uuid_v4();
        let mut envelope = serde_json::Map::new();
        envelope.insert("type".into(), Value::String("client-request".into()));
        envelope.insert("rpcId".into(), Value::String(rpc_id.clone()));
        envelope.insert("method".into(), Value::String(endpoint.into()));
        let mut payload = serde_json::Map::new();
        payload.insert("args".into(), Value::Object(args));
        envelope.insert("payload".into(), Value::Object(payload));

        let response = self
            .connection
            .post_json(&format!("/api/{endpoint}"), &Value::Object(envelope), timeout)
            .await?;
        if response.status_code != 200 {
            return Err(DshError::Http {
                status_code: response.status_code,
                message: http_rpc_status_message(response.status_code, endpoint),
                body: response.text(),
            });
        }
        let decoded: Option<serde_json::Map<String, Value>> =
            if response.content_type == "multipart/form-data" {
                let boundary = response
                    .content_type_parameters
                    .get("boundary")
                    .and_then(|v| v.clone());
                let Some(boundary) = boundary.filter(|b| !b.is_empty()) else {
                    return Err(DshError::Protocol(format!(
                        "{endpoint}: multipart result without a boundary"
                    )));
                };
                decode_binary_response(&response.body, &boundary)?
            } else {
                let text = String::from_utf8_lossy(&response.body).into_owned();
                let parsed = try_decode_json(&text);
                match parsed {
                    Some(Value::Object(m)) => Some(m),
                    _ => None,
                }
            };
        read_rpc_envelope(decoded.as_ref(), &rpc_id, endpoint)
    }

    async fn open_link(&self, options: &MuxOptions) -> DshResult<Arc<dyn MuxLink>> {
        let socket = self.connection.connect_web_socket(REMOTE_MUX_PATH, None).await?;
        let ping_interval = if is_direct_loopback(&self.connection) {
            options.loopback_ping_interval
        } else {
            options.ping_interval
        };
        Ok(Arc::new(WebSocketMuxLink::new(socket, ping_interval)))
    }

    async fn close(&self) {
        self.connection.close();
    }
}

fn is_direct_loopback(connection: &DshConnection) -> bool {
    if connection.host_header().is_some() {
        return false;
    }
    let host = connection.base_uri().host_str().unwrap_or("");
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    // Parse as IP and check loopback, mirroring Dart's InternetAddress check.
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return ip.is_loopback();
    }
    false
}

/// Decodes a multipart result whose first part is a JSON envelope and the
/// remaining parts are byte attachments (see the Dart `binary_response.dart`).
/// Returns the JSON part as a map; attachments are currently dropped, matching
/// the envelope-only contract used by `read_rpc_envelope`.
fn decode_binary_response(body: &[u8], boundary: &str) -> DshResult<Option<serde_json::Map<String, Value>>> {
    let text = String::from_utf8_lossy(body).into_owned();
    let delimiter = format!("--{boundary}");
    let mut json_part: Option<serde_json::Map<String, Value>> = None;
    for segment in text.split(&delimiter) {
        let segment = segment.trim_start_matches(['\r', '\n']);
        if segment.starts_with("--") || segment.is_empty() {
            continue;
        }
        // Split headers from body on the first blank line.
        let Some(idx) = segment.find("\r\n\r\n").or_else(|| segment.find("\n\n")) else {
            continue;
        };
        let (headers, part_body) = segment.split_at(idx);
        let is_json = headers
            .to_ascii_lowercase()
            .contains("content-type: application/json");
        if is_json && json_part.is_none() {
            if let Some(Value::Object(m)) = try_decode_json(part_body.trim()) {
                json_part = Some(m);
            }
        }
    }
    Ok(json_part)
}

/// `/api/remote.mux`: one JSON text frame per WebSocket message. The ping
/// cadence, when non-null, adds client pings for dead-link detection on
/// non-loopback or forwarded links.
///
/// A single pump task owns the socket: it forwards outbound frames from the
/// send channel, decodes inbound text frames into the inbound channel, and
/// sends periodic pings. [`start`](MuxLink::start) consumes the inbound
/// channel and validates frames before handing them to the mux.
pub struct WebSocketMuxLink {
    sender: mpsc::UnboundedSender<Message>,
    inbound: Mutex<Option<mpsc::UnboundedReceiver<Value>>>,
    lost: Arc<AtomicBool>,
    started: AtomicBool,
}

impl WebSocketMuxLink {
    fn new(
        mut socket: tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        ping_interval: Option<Duration>,
    ) -> Self {
        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Message>();
        let (in_tx, in_rx) = mpsc::unbounded_channel::<Value>();
        let mut ping = ping_interval.map(tokio::time::interval);
        if let Some(p) = ping.as_mut() {
            p.reset();
        }
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    outgoing = out_rx.recv() => {
                        match outgoing {
                            Some(Message::Close(_)) => {
                                let _ = socket.close(None).await;
                                break;
                            }
                            Some(msg) => {
                                if socket.send(msg).await.is_err() { break; }
                            }
                            None => break,
                        }
                    }
                    incoming = socket.next() => {
                        match incoming {
                            Some(Ok(Message::Text(text))) => {
                                if let Some(value) = try_decode_json(&text) {
                                    if value.is_object() && in_tx.send(value).is_err() {
                                        break;
                                    }
                                }
                                // Non-JSON / non-object text frames are
                                // reported as a protocol failure by start()
                                // via the loss channel below.
                            }
                            Some(Ok(Message::Close(_))) | None => break,
                            Some(Ok(_)) => {}
                            Some(Err(_)) => break,
                        }
                    }
                    _ = async {
                        if let Some(p) = ping.as_mut() {
                            p.tick().await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    } => {
                        if socket.send(Message::Ping(Vec::new().into())).await.is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = socket.close(None).await;
        });
        WebSocketMuxLink {
            sender: out_tx,
            inbound: Mutex::new(Some(in_rx)),
            lost: Arc::new(AtomicBool::new(false)),
            started: AtomicBool::new(false),
        }
    }
}

#[async_trait]
impl MuxLink for WebSocketMuxLink {
    fn start(&self, on_frame: FrameHandler, on_lost: LossHandler) {
        if self.started.swap(true, Ordering::SeqCst) {
            return;
        }
        let Some(mut rx) = self.inbound.lock().unwrap().take() else {
            return;
        };
        let lost = self.lost.clone();
        tokio::spawn(async move {
            while let Some(frame) = rx.recv().await {
                if lost.load(Ordering::SeqCst) {
                    return;
                }
                let stream_id = frame_stream_id(&frame);
                let ty = frame_type(&frame);
                if stream_id.is_none_or(str::is_empty)
                    || !matches!(ty, Some("item") | Some("end") | Some("error"))
                {
                    lost.store(true, Ordering::SeqCst);
                    on_lost(
                        DshError::CarrierLost("protocol failure: invalid Remote stream frame".into()),
                        Some(DshError::Protocol("invalid Remote stream frame".into())),
                    );
                    return;
                }
                on_frame(frame);
            }
            if !lost.load(Ordering::SeqCst) {
                lost.store(true, Ordering::SeqCst);
                on_lost(
                    DshError::CarrierLost("WebSocket closed".into()),
                    None,
                );
            }
        });
    }

    fn open(&self, stream_id: &str, endpoint: &str, payload: &Value) {
        self.send_frame(serde_json::json!({
            "type": "open",
            "streamId": stream_id,
            "endpoint": endpoint,
            "payload": payload,
        }));
    }

    fn send_item(&self, stream_id: &str, value: &Value) {
        self.send_frame(serde_json::json!({
            "type": "item",
            "streamId": stream_id,
            "value": value,
        }));
    }

    fn end_uplink(&self, stream_id: &str) {
        self.send_frame(serde_json::json!({
            "type": "end",
            "streamId": stream_id,
        }));
    }

    fn cancel(&self, stream_id: &str) {
        self.send_frame(serde_json::json!({
            "type": "cancel",
            "streamId": stream_id,
        }));
    }

    async fn close(&self, _code: u16, _reason: &str) {
        self.lost.store(true, Ordering::SeqCst);
        let _ = self.sender.send(Message::Close(None));
    }
}

impl WebSocketMuxLink {
    fn send_frame(&self, frame: Value) {
        if let Ok(text) = serde_json::to_string(&frame) {
            let _ = self.sender.send(Message::Text(text.into()));
        }
    }
}

pub fn decode_mux_frame(data: &str) -> DshResult<Value> {
    try_decode_json(data)
        .filter(|v| v.is_object())
        .ok_or_else(|| DshError::Protocol("invalid mux frame".to_string()))
}

pub fn frame_stream_id(frame: &Value) -> Option<&str> {
    as_string(frame.get("streamId"))
}

pub fn frame_type(frame: &Value) -> Option<&str> {
    as_string(frame.get("type"))
}

/// HashMap alias kept for peer-capability callers.
pub type PeerCapabilities = HashMap<String, bool>;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn open_link_future_is_send() {
        fn _assert_send<F: std::future::Future + Send>(_: F) {}
        // Compile-time check only: the trait object future must be Send.
        fn _check<C: Carrier>(c: &C, options: &MuxOptions) {
            _assert_send(c.open_link(options));
        }
        let _ = _check::<HttpCarrier>;
    }
}
