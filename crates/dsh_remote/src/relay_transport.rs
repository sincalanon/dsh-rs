//! Control-channel WebSocket transport over the ds-harness-remote Server,
//! ported from `packages/dsh_remote`'s `transport/relay_transport.dart`.
//!
//! * `connect` dials the Server, sends `hello`, waits for `hello.ack`,
//!   then `connect.request` and `connect.accepted`.
//! * Ciphertext travels in `relay` frames on the Control socket, or on the
//!   independent Relay node data socket the Server assigns (`relay.attach`
//!   → `relay.ready`, then `transport.selected` = `relay`).
//! * Noise handshake messages always stay on the Control socket.
//!
//! Not yet ported: lease-backed Control recovery (`control_lease.dart`),
//! WebRTC signal forwarding, gateway rediscovery, and the
//! `AdaptiveTransport` fallback driver. A Control loss here fails the
//! transport; the carrier/mux reconnects with a fresh connection.

use crate::control::{
    accept_negotiated_capabilities, decode_control_frame, decode_relay_data_frame,
    encode_control_frame, encode_relay_data_frame, ControlFrameLimits,
    RELAY_RESUME_CAPABILITY, TERMINAL_CONNECT_CODES,
};
use crate::protocol::ProtocolError;
use crate::protocol::PROTOCOL_VERSION;
use crate::transport::{
    ControlFrame, RemoteConnectionInfo, RemoteTransportClosed, RemoteTransportException,
    RemoteTransportMode, SecureHandshakeTransport, TransportResult,
};
use futures_util::{SinkExt, StreamExt};
use base64::Engine as _;
use serde_json::{json, Map, Value};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;
use url::Url;

const RELAY_OFFERED: [&str; 4] = [
    RELAY_RESUME_CAPABILITY,
    "transport.relay",
    "transport.relay.attach",
    "gateway.discovery.v1",
];
const DIRECT_OFFERED: [&str; 8] = [
    "transport.webrtc.resume.v1",
    RELAY_RESUME_CAPABILITY,
    "transport.lan",
    "transport.p2p",
    "transport.turn",
    "transport.relay",
    "transport.relay.attach",
    "gateway.discovery.v1",
];

const RETRYABLE_CODES: [&str; 5] = [
    "CONNECTION_FAILED",
    "HOST_OFFLINE",
    "RATE_LIMITED",
    "SLOW_CONSUMER",
    "RELAY_UNAVAILABLE",
];

const INCOMPATIBLE_CODES: [&str; 17] = [
    "AUTH_REQUIRED",
    "ACCOUNT_AUTH_REQUIRED",
    "CONNECTION_REPLACED",
    "CONNECTION_REJECTED",
    "PEER_IDENTITY_MISMATCH",
    "MEMBERSHIP_REQUIRED",
    "PERMISSION_DENIED",
    "FORBIDDEN",
    "DEVICE_OWNERSHIP_REQUIRED",
    "DEVICE_REVOKED",
    "DEVICE_NOT_FOUND",
    "CAPABILITY_NOT_SUPPORTED",
    "UNSUPPORTED_VERSION",
    "PROTOCOL_MISMATCH",
    "FRAME_TOO_LARGE",
    "AUTH_INVALID",
    "TOKEN_EXPIRED",
];

/// Close-reason classification (ported from `protocol/close_semantics.dart`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ControlCloseClassification {
    pub server_shutdown: bool,
    pub heartbeat_timeout: bool,
    pub rediscover_gateway: bool,
    pub retryable: bool,
    pub replaced: bool,
}

pub fn classify_control_close(code: Option<u16>, reason: Option<&str>) -> ControlCloseClassification {
    let normalized = reason.map(str::trim).unwrap_or("");
    let shutdown = matches!(code, Some(4009) | Some(4001) | Some(1013)) && normalized == "server shutdown";
    let heartbeat = (code == Some(4009) && normalized == "heartbeat timeout")
        || (code == Some(4001) && normalized == "CONNECTION_FAILED");
    ControlCloseClassification {
        server_shutdown: shutdown,
        heartbeat_timeout: heartbeat,
        rediscover_gateway: code == Some(1013) && reason == Some("rediscover gateway"),
        retryable: shutdown
            || heartbeat
            || matches!(code.unwrap_or(1006), 1000 | 1001 | 1006 | 1011 | 1012 | 1013),
        replaced: code == Some(4003),
    }
}

enum SocketKind {
    Control,
    Data,
}

/// One WebSocket: outbound frames go through `sender`; inbound text frames
/// arrive on `inbound` and are dispatched by the transport's pump task.
struct WsSocket {
    sender: mpsc::UnboundedSender<Message>,
    inbound: mpsc::UnboundedReceiver<String>,
}

struct TransportInner {
    info: Option<Arc<RemoteConnectionInfo>>,
    lease: Option<Arc<crate::control_lease::ControlLease>>,
    recovery_ticket: Option<String>,
    relay_recovery_ticket: Option<String>,
    web_rtc_alive: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    control: Option<mpsc::UnboundedSender<Message>>,
    data: Option<mpsc::UnboundedSender<Message>>,
    control_inbound: Option<mpsc::UnboundedReceiver<String>>,
    data_inbound: Option<mpsc::UnboundedReceiver<String>>,
    connection_id: Option<String>,
    negotiated: Vec<String>,
    direct: Vec<String>,
    limits: ControlFrameLimits,
    heartbeat_ms: i64,
    last_received: Instant,
    closed: bool,
    closed_notified: bool,
    pending_close: Option<RemoteTransportClosed>,
    on_data: Option<DataHandler>,
    on_handshake: Option<HandshakeHandler>,
    on_closed: Option<ClosedHandler>,
    backlog: Vec<BacklogAction>,
    relay_assignment: Option<Map<String, Value>>,
    on_signal: Option<Arc<dyn Fn(ControlFrame) + Send + Sync>>,
    relay_epoch: Option<i64>,
    data_ready: bool,
    data_opening: Option<tokio::sync::oneshot::Sender<Result<(), RemoteTransportException>>>,
    ready_tx: Option<tokio::sync::oneshot::Sender<Result<(), RemoteTransportException>>>,
}

enum BacklogAction {
    Data(Vec<u8>, Option<u64>),
    Handshake(u32, Vec<u8>),
}

type DataHandler = Arc<dyn Fn(Vec<u8>, Option<u64>) + Send + Sync>;
type HandshakeHandler = Arc<dyn Fn(u32, Vec<u8>) + Send + Sync>;
type ClosedHandler = Arc<dyn Fn(RemoteTransportClosed) + Send + Sync>;

pub struct RelayTransport {
    device_id: String,
    host_device_id: String,
    #[allow(dead_code)]
    url: Url,
    access_token: String,
    client_version: Option<String>,
    timeout: Duration,
    offered: Vec<String>,
    preferred_transports: Option<Vec<String>>,
    inner: Mutex<TransportInner>,
    self_weak: std::sync::OnceLock<Weak<Self>>,
}

impl RelayTransport {
    /// Connects and waits for `connect.accepted`.
    ///
    /// Throws [`RemoteTransportException`]: `CONNECTION_FAILED` (socket,
    /// timeout), `AUTH_INVALID` / `TOKEN_EXPIRED` (access token refused),
    /// `HOST_OFFLINE`, `MEMBERSHIP_REQUIRED`, `CAPABILITY_NOT_SUPPORTED`,
    /// `CONNECTION_REJECTED` (Host refused), `INVALID_MESSAGE` (protocol
    /// violation).
    #[allow(clippy::too_many_arguments)]
    pub async fn connect(
        url: Url,
        device_id: String,
        access_token: String,
        host_device_id: String,
        client_version: Option<String>,
        timeout: Duration,
        offer_direct: bool,
        preferred_transports: Option<Vec<String>>,
    ) -> TransportResult<Arc<Self>> {
        let control = connect_socket(&url, timeout).await?;
        let offered: Vec<String> = if offer_direct {
            DIRECT_OFFERED.iter().map(|s| s.to_string()).collect()
        } else {
            RELAY_OFFERED.iter().map(|s| s.to_string()).collect()
        };
        let transport = Arc::new(RelayTransport {
            device_id,
            host_device_id,
            url,
            access_token,
            client_version,
            timeout,
            offered,
            preferred_transports,
            inner: Mutex::new(TransportInner {
                info: None,
                lease: None,
                recovery_ticket: None,
                relay_recovery_ticket: None,
                web_rtc_alive: None,
                control: Some(control.sender),
                control_inbound: Some(control.inbound),
                data: None,
                data_inbound: None,
                connection_id: None,
                negotiated: Vec::new(),
                direct: Vec::new(),
                limits: ControlFrameLimits::default(),
                heartbeat_ms: 25_000,
                last_received: Instant::now(),
                closed: false,
                closed_notified: false,
                pending_close: None,
                on_data: None,
                on_handshake: None,
                on_closed: None,
                backlog: Vec::new(),
                relay_assignment: None,
                on_signal: None,
                relay_epoch: None,
                data_ready: false,
                data_opening: None,
                ready_tx: None,
            }),
            self_weak: std::sync::OnceLock::new(),
        });
        let _ = transport.self_weak.set(Arc::downgrade(&transport));
        transport.open().await?;
        if transport.direct_transports().is_empty() {
            transport.select_relay().await?;
        }
        Ok(transport)
    }

    fn upgrade(&self) -> Arc<Self> {
        self.self_weak
            .get()
            .and_then(Weak::upgrade)
            .expect("RelayTransport used after Arc drop")
    }

    pub fn direct_transports(&self) -> Vec<String> {
        self.inner.lock().unwrap().direct.clone()
    }

    pub fn heartbeat_interval(&self) -> Duration {
        Duration::from_millis(self.inner.lock().unwrap().heartbeat_ms as u64)
    }

    fn can_use_relay(&self) -> bool {
        self.inner
            .lock()
            .unwrap()
            .negotiated
            .iter()
            .any(|c| c == "transport.relay")
    }

    async fn open(&self) -> TransportResult<()> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.inner.lock().unwrap().ready_tx = Some(tx);
        self.pump(SocketKind::Control);
        let token = self.access_token.clone();
        self.send_hello(&token)?;
        match tokio::time::timeout(self.timeout, rx).await {
            Ok(Ok(Ok(()))) => Ok(()),
            Ok(Ok(Err(e))) => Err(e),
            Ok(Err(_)) => {
                self.fail(RemoteTransportClosed::new(
                    "CONNECTION_FAILED",
                    "Relay control handshake timed out.",
                ));
                Err(RemoteTransportException::new(
                    "CONNECTION_FAILED",
                    "Relay control handshake timed out.",
                ))
            }
            Err(_) => {
                self.fail(RemoteTransportClosed::new(
                    "CONNECTION_FAILED",
                    "Relay control handshake timed out.",
                ));
                Err(RemoteTransportException::new(
                    "CONNECTION_FAILED",
                    "Relay control handshake timed out.",
                ))
            }
        }
    }

    /// Spawn the inbound dispatcher for a socket: every text frame is
    /// handled synchronously on this transport; a closed socket fails the
    /// transport.
    fn pump(&self, kind: SocketKind) {
        let this = self.upgrade();
        let mut inbound = {
            let mut inner = self.inner.lock().unwrap();
            match kind {
                SocketKind::Control => inner.control_inbound.take().expect("control inbound"),
                SocketKind::Data => inner.data_inbound.take().expect("data inbound"),
            }
        };
        tokio::spawn(async move {
            while let Some(text) = inbound.recv().await {
                match kind {
                    SocketKind::Control => this.on_control_text(&text),
                    SocketKind::Data => this.on_data_text(&text),
                }
            }
            this.fail(RemoteTransportClosed::new(
                "CONNECTION_FAILED",
                "Control socket closed.",
            ));
        });
    }

    fn send_hello(&self, token: &str) -> TransportResult<()> {
        let mut payload = Map::new();
        payload.insert("role".into(), Value::String("client".into()));
        payload.insert("deviceId".into(), Value::String(self.device_id.clone()));
        payload.insert("accessToken".into(), Value::String(token.into()));
        payload.insert(
            "protocols".into(),
            Value::Array(vec![Value::Number(PROTOCOL_VERSION.into())]),
        );
        payload.insert(
            "capabilities".into(),
            Value::Array(self.offered.iter().map(|c| Value::String(c.clone())).collect()),
        );
        if let Some(version) = &self.client_version {
            payload.insert("clientVersion".into(), Value::String(version.clone()));
        }
        self.send_control("hello", payload)
    }

    fn send_control(&self, type_: &str, payload: Map<String, Value>) -> TransportResult<()> {
        let limits = self.inner.lock().unwrap().limits;
        let frame = ControlFrame::new(type_, payload);
        let encoded = encode_control_frame(&frame, limits).map_err(|e| {
            RemoteTransportException::new(e.code.unwrap_or("INVALID_MESSAGE"), e.message)
        })?;
        let inner = self.inner.lock().unwrap();
        let Some(socket) = inner.control.as_ref() else {
            return Err(RemoteTransportException::new(
                "CONNECTION_FAILED",
                "The relay control socket is closed.",
            ));
        };
        if inner.closed {
            return Err(RemoteTransportException::new(
                "CONNECTION_FAILED",
                "The relay control socket is closed.",
            ));
        }
        socket
            .send(Message::Text(encoded.into()))
            .map_err(|_| RemoteTransportException::new("CONNECTION_FAILED", "Control socket write failed."))
    }

    fn send_data(&self, type_: &str, payload: Map<String, Value>) -> TransportResult<()> {
        let limits = self.inner.lock().unwrap().limits;
        let frame = ControlFrame::new(type_, payload);
        let encoded = encode_relay_data_frame(&frame, limits).map_err(|e| {
            RemoteTransportException::new(e.code.unwrap_or("INVALID_MESSAGE"), e.message)
        })?;
        let inner = self.inner.lock().unwrap();
        let Some(socket) = inner.data.as_ref() else {
            return Err(RemoteTransportException::new(
                "CONNECTION_FAILED",
                "Relay data socket is not open.",
            ));
        };
        socket
            .send(Message::Text(encoded.into()))
            .map_err(|_| RemoteTransportException::new("CONNECTION_FAILED", "Relay data socket write failed."))?;
        Ok(())
    }

    fn require_connection(&self) -> TransportResult<String> {
        let inner = self.inner.lock().unwrap();
        if inner.closed {
            return Err(RemoteTransportException::new(
                "CONNECTION_FAILED",
                "The relay connection is closed.",
            ));
        }
        inner.connection_id.clone().ok_or_else(|| {
            RemoteTransportException::new(
                "CONNECTION_FAILED",
                "relay connection has not been authorized",
            )
        })
    }

    /// Select Relay on this already-authorized tunnel after a provisional RTC
    /// attempt fails. No Noise state exists yet; no new Control tunnel is needed.
    pub async fn select_relay(&self) -> TransportResult<()> {
        let connection_id = self.require_connection()?;
        if !self.can_use_relay() {
            return Err(RemoteTransportException::new(
                "CAPABILITY_NOT_SUPPORTED",
                "Server did not negotiate Relay fallback.",
            ));
        }
        let assignment = self.inner.lock().unwrap().relay_assignment.clone();
        if let Some(assignment) = assignment {
            let (tx, rx) = tokio::sync::oneshot::channel();
            {
                let mut inner = self.inner.lock().unwrap();
                inner.data_opening = Some(tx);
                inner.relay_epoch = assignment.get("relayEpoch").and_then(Value::as_i64);
            }
            let endpoint = assignment
                .get("relayEndpoint")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    RemoteTransportException::new(
                        "CONNECTION_FAILED",
                        "Relay assignment is missing its endpoint.",
                    )
                })?
                .to_string();
            let ticket = assignment
                .get("relayTicket")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    RemoteTransportException::new(
                        "CONNECTION_FAILED",
                        "Relay assignment is missing its ticket.",
                    )
                })?
                .to_string();
            self.attach(Url::parse(&endpoint).map_err(|_| {
                RemoteTransportException::new("CONNECTION_FAILED", "Relay endpoint is not a URL.")
            })?, &ticket);
            match tokio::time::timeout(self.timeout, rx).await {
                Ok(Ok(Ok(()))) => {}
                Ok(Ok(Err(e))) => return Err(e),
                Ok(Err(_)) => {
                    self.fail(RemoteTransportClosed::new(
                        "CONNECTION_FAILED",
                        "Relay data attach timed out.",
                    ));
                    return Err(RemoteTransportException::new(
                        "CONNECTION_FAILED",
                        "Relay data attach timed out.",
                    ));
                }
                Err(_) => {
                    self.fail(RemoteTransportClosed::new(
                        "CONNECTION_FAILED",
                        "Relay data attach timed out.",
                    ));
                    return Err(RemoteTransportException::new(
                        "CONNECTION_FAILED",
                        "Relay data attach timed out.",
                    ));
                }
            }
            self.inner.lock().unwrap().data_opening = None;
        }
        self.require_connection()?;
        self.send_control(
            "transport.selected",
            json!({
                "connectionId": connection_id,
                "targetDeviceId": self.host_device_id,
                "transport": "relay",
            })
            .as_object()
            .unwrap()
            .clone(),
        )
    }

    fn attach(&self, endpoint: Url, ticket: &str) {
        let this = self.upgrade();
        let ticket = ticket.to_string();
        tokio::spawn(async move {
            match connect_socket(&endpoint, this.timeout).await {
                Ok(socket) => {
                    if this.inner.lock().unwrap().closed {
                        return;
                    }
                    {
                        let mut inner = this.inner.lock().unwrap();
                        inner.data = Some(socket.sender);
                        inner.data_inbound = Some(socket.inbound);
                    }
                    this.pump(SocketKind::Data);
                    let payload = json!({
                        "connectionId": this.require_connection().unwrap_or_default(),
                        "deviceId": this.device_id,
                        "peerDeviceId": this.host_device_id,
                        "ticket": ticket,
                    })
                    .as_object()
                    .unwrap()
                    .clone();
                    if let Err(e) = this.send_data("relay.attach", payload) {
                        this.fail(RemoteTransportClosed::new(e.code, e.message));
                    }
                }
                Err(_) => {
                    this.fail(RemoteTransportClosed::new(
                        "CONNECTION_FAILED",
                        "Relay data socket failed.",
                    ));
                }
            }
        });
    }

    fn on_control_text(&self, raw: &str) {
        let limits = self.inner.lock().unwrap().limits;
        let frame = match decode_control_frame(raw, limits) {
            Ok(frame) => frame,
            Err(error) => {
                let code = if error.code == Some("INVALID_MESSAGE") {
                    "PROTOCOL_MISMATCH"
                } else {
                    error.code.unwrap_or("INVALID_MESSAGE")
                };
                self.fail(RemoteTransportClosed {
                    code: code.into(),
                    message: error.message,
                    retryable: false,
                    close_code: None,
                });
                return;
            }
        };
        self.inner.lock().unwrap().last_received = Instant::now();
        if let Err(error) = self.handle(frame) {
            if let Some(code) = error.code {
                self.fail(RemoteTransportClosed {
                    code: code.into(),
                    message: error.message,
                    retryable: !INCOMPATIBLE_CODES.contains(&code),
                    close_code: None,
                });
            } else {
                self.fail(RemoteTransportClosed {
                    code: "INVALID_MESSAGE".into(),
                    message: error.message,
                    retryable: false,
                    close_code: None,
                });
            }
        }
    }

    fn on_data_text(&self, raw: &str) {
        let limits = self.inner.lock().unwrap().limits;
        let frame = match decode_relay_data_frame(raw, limits) {
            Ok(frame) => frame,
            Err(error) => {
                let code = if error.code == Some("INVALID_MESSAGE") {
                    "PROTOCOL_MISMATCH"
                } else {
                    error.code.unwrap_or("INVALID_MESSAGE")
                };
                self.fail(RemoteTransportClosed {
                    code: code.into(),
                    message: error.message,
                    retryable: false,
                    close_code: None,
                });
                return;
            }
        };
        if let Err(error) = self.handle_data(frame) {
            if let Some(code) = error.code {
                self.fail(RemoteTransportClosed {
                    code: code.into(),
                    message: error.message,
                    retryable: !INCOMPATIBLE_CODES.contains(&code),
                    close_code: None,
                });
            }
        }
    }

    fn handle(&self, frame: ControlFrame) -> Result<(), ProtocolError> {
        let p = frame.payload.clone();
        match frame.type_.as_str() {
            "hello.ack" => {
                if self.inner.lock().unwrap().connection_id.is_some() {
                    return Err(ProtocolError::new("Unexpected hello.ack."));
                }
                let negotiated = accept_negotiated_capabilities(
                    &self.offered,
                    p.get("capabilities").and_then(Value::as_array).map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(str::to_string))
                            .collect::<Vec<_>>()
                    })
                    .as_deref(),
                )
                .map_err(|e| ProtocolError::with_code(e.message, "CAPABILITY_NOT_SUPPORTED"))?;
                {
                    let mut inner = self.inner.lock().unwrap();
                    inner.negotiated = negotiated;
                    inner.limits = ControlFrameLimits {
                        max_control_frame_bytes: p
                            .get("maxControlFrameBytes")
                            .and_then(Value::as_i64)
                            .map(|n| n as usize),
                        max_relay_frame_bytes: p
                            .get("maxRelayFrameBytes")
                            .and_then(Value::as_i64)
                            .map(|n| n as usize),
                    };
                    inner.heartbeat_ms = p
                        .get("heartbeatIntervalMs")
                        .and_then(Value::as_i64)
                        .unwrap_or(25_000);
                    inner.direct = if p.get("webrtcEnabled") == Some(&Value::Bool(false)) {
                        Vec::new()
                    } else {
                        let preferred = self
                            .preferred_transports
                            .clone()
                            .unwrap_or_else(|| vec!["lan".into(), "p2p".into(), "turn".into()]);
                        preferred
                            .into_iter()
                            .filter(|t| t != "relay" && inner.negotiated.contains(&format!("transport.{t}")))
                            .collect()
                    };
                }
                if self.inner.lock().unwrap().direct.is_empty() && !self.can_use_relay() {
                    return Err(ProtocolError::with_code(
                        "Server did not negotiate a supported transport.",
                        "CAPABILITY_NOT_SUPPORTED",
                    ));
                }
                let mut preferred: Vec<Value> = self
                    .inner
                    .lock()
                    .unwrap()
                    .direct
                    .iter()
                    .map(|t| Value::String(t.clone()))
                    .collect();
                if self.can_use_relay() {
                    preferred.push(Value::String("relay".into()));
                }
                self.send_control(
                    "connect.request",
                    json!({
                        "hostDeviceId": self.host_device_id,
                        "preferredTransports": preferred,
                    })
                    .as_object()
                    .unwrap()
                    .clone(),
                )
                .map_err(|e| ProtocolError::new(e.message))?;
                Ok(())
            }
            "connect.accepted" => {
                let mut inner = self.inner.lock().unwrap();
                if inner.connection_id.is_some() {
                    return Err(ProtocolError::new("Unexpected connect.accepted."));
                }
                let Some(connection_id) = p.get("connectionId").and_then(Value::as_str) else {
                    return Err(ProtocolError::new("connect.accepted is missing connectionId."));
                };
                inner.connection_id = Some(connection_id.to_string());
                inner.info = Some(Arc::new(RemoteConnectionInfo {
                    connection_id: connection_id.to_string(),
                    local_device_id: self.device_id.clone(),
                    remote_device_id: self.host_device_id.clone(),
                }));
                if p.get("relayEndpoint").and_then(Value::as_str).is_some()
                    && p.get("relayTicket").and_then(Value::as_str).is_some()
                {
                    inner.relay_assignment = Some(p.clone());
                }
                inner.recovery_ticket = p
                    .get("recoveryTicket")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                inner.relay_recovery_ticket = p
                    .get("relayRecoveryTicket")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                if let Some(tx) = inner.ready_tx.take() {
                    let _ = tx.send(Ok(()));
                }
                Ok(())
            }
            "connect.rejected" => {
                let connection_id = p.get("connectionId").and_then(Value::as_str);
                if let Some(id) = connection_id {
                    if let Some(current) = self.inner.lock().unwrap().connection_id.clone() {
                        if current != id {
                            return Ok(());
                        }
                    }
                }
                let code = p
                    .get("code")
                    .and_then(Value::as_str)
                    .unwrap_or("CONNECTION_REJECTED")
                    .to_string();
                self.fail(RemoteTransportClosed {
                    code: code.clone(),
                    message: p
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("The Host rejected the connection.")
                        .to_string(),
                    retryable: RETRYABLE_CODES.contains(&code.as_str()),
                    close_code: None,
                });
                Ok(())
            }
            "error" => {
                let connection_id = p.get("connectionId").and_then(Value::as_str);
                if let Some(id) = connection_id {
                    if let Some(current) = self.inner.lock().unwrap().connection_id.clone() {
                        if current != id {
                            return Ok(());
                        }
                    }
                }
                let code = p
                    .get("code")
                    .and_then(Value::as_str)
                    .unwrap_or("CONNECTION_FAILED")
                    .to_string();
                let retryable = !INCOMPATIBLE_CODES.contains(&code.as_str())
                    && p
                        .get("retryable")
                        .and_then(Value::as_bool)
                        .unwrap_or(RETRYABLE_CODES.contains(&code.as_str()));
                self.fail(RemoteTransportClosed {
                    code,
                    message: p
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("The Server returned an error.")
                        .to_string(),
                    retryable,
                    close_code: None,
                });
                Ok(())
            }
            "connection.lease.ack" => {
                let lease = self.inner.lock().unwrap().lease.clone();
                if let Some(lease) = lease {
                    lease.acknowledge(&p);
                }
                Ok(())
            }
            "relay" => {
                self.receive_relay(&p);
                Ok(())
            }
            "secure.handshake" => {
                self.receive_handshake(&p);
                Ok(())
            }
            "ping" => {
                let _ = self.send_control("pong", p.clone());
                Ok(())
            }
            "signal.answer" | "signal.ice" | "transport.selected" => {
                let connection_id = p.get("connectionId").and_then(Value::as_str);
                let target = p.get("targetDeviceId").and_then(Value::as_str);
                let current = self.inner.lock().unwrap().connection_id.clone();
                if connection_id == current.as_deref() && target == Some(self.device_id.as_str()) {
                    if let Some(handler) = self.inner.lock().unwrap().on_signal.clone() {
                        handler(frame);
                    }
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn handle_data(&self, frame: ControlFrame) -> Result<(), ProtocolError> {
        let p = frame.payload.clone();
        match frame.type_.as_str() {
            "relay.ready" => {
                let inner = self.inner.lock().unwrap();
                if inner.connection_id.as_deref() != p.get("connectionId").and_then(Value::as_str)
                    || (inner.relay_epoch.is_some()
                        && p.get("epoch").and_then(Value::as_i64) != inner.relay_epoch)
                    || (p.contains_key("deviceId")
                        && p.get("deviceId").and_then(Value::as_str) != Some(self.device_id.as_str()))
                    || (p.contains_key("peerDeviceId")
                        && p.get("peerDeviceId").and_then(Value::as_str)
                            != Some(self.host_device_id.as_str()))
                {
                    return Err(ProtocolError::new(
                        "Relay data attach does not match the assigned connection.",
                    ));
                }
                let mut inner = self.inner.lock().unwrap();
                inner.data_ready = true;
                if let Some(tx) = inner.data_opening.take() {
                    let _ = tx.send(Ok(()));
                }
                Ok(())
            }
            "relay.detach" => {
                self.fail(RemoteTransportClosed::new(
                    "CONNECTION_FAILED",
                    "The Host detached from the Relay node.",
                ));
                Ok(())
            }
            "ping" => {
                let _ = self.send_data("pong", p);
                Ok(())
            }
            "relay" => {
                self.receive_relay(&p);
                Ok(())
            }
            "secure.handshake" => {
                self.receive_handshake(&p);
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn receive_relay(&self, p: &Map<String, Value>) {
        let inner = self.inner.lock().unwrap();
        if inner.connection_id.as_deref() != p.get("connectionId").and_then(Value::as_str)
            || (inner.data.is_some() && !inner.data_ready)
        {
            drop(inner);
            self.fail(RemoteTransportClosed::new(
                "INVALID_MESSAGE",
                "Received a relay frame for an unknown connection.",
            ));
            return;
        }
        let Ok(data) = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(p.get("ciphertext").and_then(Value::as_str).unwrap_or(""))
        else {
            return;
        };
        let counter = p.get("counter").and_then(Value::as_i64).map(|c| c as u64);
        self.deliver(BacklogAction::Data(data, counter));
    }

    fn receive_handshake(&self, p: &Map<String, Value>) {
        let inner = self.inner.lock().unwrap();
        if inner.connection_id.as_deref() != p.get("connectionId").and_then(Value::as_str) {
            drop(inner);
            self.fail(RemoteTransportClosed::new(
                "INVALID_MESSAGE",
                "Received a secure handshake frame for an unknown connection.",
            ));
            return;
        }
        let Ok(data) = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(p.get("data").and_then(Value::as_str).unwrap_or(""))
        else {
            return;
        };
        let step = p.get("step").and_then(Value::as_i64).unwrap_or(0) as u32;
        self.deliver(BacklogAction::Handshake(step, data));
    }

    fn deliver(&self, action: BacklogAction) {
        let mut inner = self.inner.lock().unwrap();
        if inner.on_data.is_none() && inner.on_handshake.is_none() {
            inner.backlog.push(action);
            return;
        }
        drop(inner);
        match action {
            BacklogAction::Data(ciphertext, counter) => {
                if let Some(handler) = self.inner.lock().unwrap().on_data.clone() {
                    handler(ciphertext, counter);
                }
            }
            BacklogAction::Handshake(step, data) => {
                if let Some(handler) = self.inner.lock().unwrap().on_handshake.clone() {
                    handler(step, data);
                }
            }
        }
    }

    fn fail(&self, reason: RemoteTransportClosed) {
        let mut inner = self.inner.lock().unwrap();
        if inner.closed {
            return;
        }
        inner.closed = true;
        inner.pending_close = Some(reason.clone());
        if let Some(tx) = inner.ready_tx.take() {
            let _ = tx.send(Err(RemoteTransportException::new(reason.code.clone(), reason.message.clone())));
        }
        if let Some(tx) = inner.data_opening.take() {
            let _ = tx.send(Err(RemoteTransportException::new(reason.code.clone(), reason.message.clone())));
        }
        if !inner.closed_notified {
            inner.closed_notified = true;
            if let Some(handler) = inner.on_closed.clone() {
                drop(inner);
                handler(reason);
            }
        }
    }

    /// Called by the secure-channel owner only after registering its
    /// receiver: arms the authorization lease with the recovery ticket.
    pub fn mark_secure_ready(&self) {
        let (connection_id, ticket) = {
            let inner = self.inner.lock().unwrap();
            if inner.closed || inner.lease.is_some() || inner.connection_id.is_none() {
                return;
            }
            let ticket = if inner.web_rtc_alive.is_some() {
                inner.recovery_ticket.clone()
            } else {
                inner.relay_recovery_ticket.clone()
            };
            match ticket {
                Some(ticket) => (inner.connection_id.clone().unwrap(), ticket),
                None => return,
            }
        };
        let this_req = self.upgrade();
        let this_exp = self.upgrade();
        let lease = crate::control_lease::ControlLease::new(
            connection_id,
            ticket,
            Arc::new(move |payload: Map<String, Value>| {
                this_req.send_control("connection.lease.request", payload).is_ok()
            }),
            Arc::new(move || {
                this_exp.fail(RemoteTransportClosed::new(
                    "CONNECTION_FAILED",
                    "Control authorization lease expired.",
                ));
            }),
        );
        self.inner.lock().unwrap().lease = Some(lease.clone());
        lease.start();
    }

    /// Receives this connection's `signal.answer`, `signal.ice` and
    /// `transport.selected` frames (WebRTC negotiation).
    pub fn set_on_signal(&self, handler: Option<Arc<dyn Fn(ControlFrame) + Send + Sync>>) {
        self.inner.lock().unwrap().on_signal = handler;
    }

    /// Sends a WebRTC signaling frame (`signal.offer`, `signal.ice` or
    /// `transport.selected`) for this connection to the Host.
    pub fn send_signal(&self, type_: &str, payload: Map<String, Value>) -> TransportResult<()> {
        let id = self.require_connection()?;
        let mut frame = payload;
        frame.insert("connectionId".into(), Value::String(id));
        frame.insert("targetDeviceId".into(), Value::String(self.host_device_id.clone()));
        self.send_control(type_, frame)
    }

    /// Called by WebRtcTransport only after DataChannel open + selected.
    pub fn confirm_webrtc_data_plane(&self, is_alive: Arc<dyn Fn() -> bool + Send + Sync>) {
        self.inner.lock().unwrap().web_rtc_alive = Some(is_alive);
    }

    /// Check Control liveness on foreground/network kicks.
    pub fn check_control_health(&self) {
        if self.inner.lock().unwrap().lease.as_ref().is_some_and(|l| !l.is_valid()) {
            return;
        }
        let inner = self.inner.lock().unwrap();
        if inner.closed {
            return;
        }
        let timeout_ms = std::cmp::max(15_000, inner.heartbeat_ms * 3);
        if inner.last_received.elapsed().as_millis() as i64 >= timeout_ms {
            drop(inner);
            self.fail(RemoteTransportClosed {
                code: "HEARTBEAT_TIMEOUT".into(),
                message: "Control heartbeat timed out.".into(),
                retryable: true,
                close_code: Some(4009),
            });
        }
    }
}

/// Opens a WebSocket and returns a socket handle. Inbound text frames are
/// forwarded to `inbound`; outbound frames are written from `sender`.
async fn connect_socket(url: &Url, timeout: Duration) -> TransportResult<WsSocket> {
    let ws_url = match url.scheme() {
        "https" => {
            let mut ws = url.clone();
            let _ = ws.set_scheme("wss");
            ws
        }
        "http" => {
            let mut ws = url.clone();
            let _ = ws.set_scheme("ws");
            ws
        }
        _ => url.clone(),
    };
    let (mut stream, _) =
        tokio::time::timeout(timeout, tokio_tungstenite::connect_async(ws_url.as_str()))
        .await
        .map_err(|_| {
            RemoteTransportException::new("CONNECTION_FAILED", "Control WebSocket connect timed out.")
        })?
        .map_err(|e| match e {
            tokio_tungstenite::tungstenite::Error::Http(response) => {
                let status = response.status().as_u16();
                RemoteTransportException {
                    code: match status {
                        401 => "AUTH_INVALID".into(),
                        403 => "PERMISSION_DENIED".into(),
                        429 => "RATE_LIMITED".into(),
                        _ => "CONNECTION_FAILED".into(),
                    },
                    message: format!("Control WebSocket failed (HTTP {status})."),
                    retryable: status != 401 && status != 403,
                    close_code: None,
                }
            }
            other => RemoteTransportException::new(
                "CONNECTION_FAILED",
                format!("Control WebSocket connect failed: {other}"),
            ),
        })?;
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Message>();
    let (in_tx, in_rx) = mpsc::unbounded_channel::<String>();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                outgoing = out_rx.recv() => {
                    match outgoing {
                        Some(Message::Close(_)) => {
                            let _ = stream.close(None).await;
                            break;
                        }
                        Some(message) => {
                            if stream.send(message).await.is_err() { break; }
                        }
                        None => break,
                    }
                }
                incoming = stream.next() => {
                    match incoming {
                        Some(Ok(Message::Text(text))) => {
                            if in_tx.send(text.to_string()).is_err() { break; }
                        }
                        Some(Ok(Message::Close(_))) | None => break,
                        Some(Ok(_)) => {}
                        Some(Err(_)) => break,
                    }
                }
            }
        }
        let _ = stream.close(None).await;
    });
    Ok(WsSocket {
        sender: out_tx,
        inbound: in_rx,
    })
}

#[async_trait::async_trait]
impl SecureHandshakeTransport for RelayTransport {
    fn mode(&self) -> RemoteTransportMode {
        RemoteTransportMode::Relay
    }

    fn info(&self) -> Arc<RemoteConnectionInfo> {
        // The connection id is set once `connect.accepted` arrives; the
        // secure channel only calls this after `connect` returns, when the
        // id is present.
        self.inner
            .lock()
            .unwrap()
            .info
            .clone()
            .expect("relay connection has not been authorized")
    }

    fn listen(
        &self,
        on_data: Arc<dyn Fn(Vec<u8>, Option<u64>) + Send + Sync>,
        on_handshake: Arc<dyn Fn(u32, Vec<u8>) + Send + Sync>,
        on_closed: Arc<dyn Fn(RemoteTransportClosed) + Send + Sync>,
    ) {
        let mut inner = self.inner.lock().unwrap();
        inner.on_data = Some(on_data);
        inner.on_handshake = Some(on_handshake);
        inner.on_closed = Some(on_closed.clone());
        let backlog = std::mem::take(&mut inner.backlog);
        let pending = inner.pending_close.clone();
        drop(inner);
        for action in backlog {
            match action {
                BacklogAction::Data(ciphertext, counter) => {
                    if let Some(handler) = self.inner.lock().unwrap().on_data.clone() {
                        handler(ciphertext, counter);
                    }
                }
                BacklogAction::Handshake(step, data) => {
                    if let Some(handler) = self.inner.lock().unwrap().on_handshake.clone() {
                        handler(step, data);
                    }
                }
            }
        }
        if let Some(reason) = pending {
            if !self.inner.lock().unwrap().closed_notified {
                self.inner.lock().unwrap().closed_notified = true;
                on_closed(reason);
            }
        }
    }

    async fn send_handshake(&self, step: u32, data: &[u8]) -> TransportResult<()> {
        let id = self.require_connection()?;
        self.send_control(
            "secure.handshake",
            json!({
                "connectionId": id,
                "targetDeviceId": self.host_device_id,
                "step": step,
                "data": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data),
            })
            .as_object()
            .unwrap()
            .clone(),
        )
    }

    async fn send(&self, ciphertext: &[u8], counter: u64) -> TransportResult<()> {
        let id = self.require_connection()?;
        let payload = json!({
            "connectionId": id,
            "targetDeviceId": self.host_device_id,
            "counter": counter,
            "ciphertext": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(ciphertext),
        })
        .as_object()
        .unwrap()
        .clone();
        if self.inner.lock().unwrap().data.is_some() {
            self.send_data("relay", payload)
        } else {
            self.send_control("relay", payload)
        }
    }

    async fn close(&self) {
        self.fail(RemoteTransportClosed {
            code: "CLIENT_CLOSED".into(),
            message: "The client closed the connection.".into(),
            retryable: false,
            close_code: None,
        });
    }
}

impl RelayTransport {
    /// Connection info, valid after `connect.accepted`.
    pub fn connection_info(&self) -> Option<RemoteConnectionInfo> {
        let inner = self.inner.lock().unwrap();
        inner.connection_id.as_ref().map(|id| RemoteConnectionInfo {
            connection_id: id.clone(),
            local_device_id: self.device_id.clone(),
            remote_device_id: self.host_device_id.clone(),
        })
    }
}

#[allow(dead_code)]
fn _unused_terminal_codes() -> &'static [&'static str] {
    &TERMINAL_CONNECT_CODES
}

#[allow(dead_code)]
fn _unused_atomic() -> AtomicBool {
    AtomicBool::new(false)
}
