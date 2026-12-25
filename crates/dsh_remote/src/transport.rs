//! Data-plane abstraction under the Noise secure channel, ported from
//! `packages/dsh_remote`'s `transport/transport.dart`.
//!
//! Every transport delivers opaque Noise messages between this client and
//! one Host connection authorized by the Server (`connect.accepted`), and
//! relays the two Noise handshake messages (always over the Server Control
//! channel). Implementations:
//!
//! * [`RelayTransport`] — ciphertext inside `relay` frames, on the Control
//!   socket or on the Relay node data socket the Server assigns;
//! * WebRtcTransport — LAN / P2P / TURN: a DataChannel named `dsh`
//!   (`ordered: true`) carrying binary ciphertext, negotiated with
//!   `signal.offer/answer/ice` and announced with `transport.selected`
//!   before the handshake; a failed attempt falls back to the Relay.
//!
//! Both implement this interface, so the secure channel, RPC layer and
//! carrier do not change.

use crate::protocol::{decode_wire_json, ProtocolError, ProtocolResult, PROTOCOL_VERSION};
use serde_json::{Map, Value};
use std::fmt;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteTransportMode {
    Lan,
    P2p,
    Turn,
    Relay,
}

impl RemoteTransportMode {
    pub fn wire(&self) -> &'static str {
        match self {
            RemoteTransportMode::Lan => "lan",
            RemoteTransportMode::P2p => "p2p",
            RemoteTransportMode::Turn => "turn",
            RemoteTransportMode::Relay => "relay",
        }
    }
}

/// Server-selected Control/TURN entry, independent of the eventual data path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteGatewayLane {
    Primary,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteIpVersion {
    Ipv4,
    Ipv6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteIceProtocol {
    Udp,
    Tcp,
}

/// Selected ICE pair metadata only; never retains candidate addresses or URLs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemotePeerNetworkInfo {
    pub local_ip_version: Option<RemoteIpVersion>,
    pub remote_ip_version: Option<RemoteIpVersion>,
    pub protocol: Option<RemoteIceProtocol>,
}

/// Payload-free reasons for trying a less preferred data plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteNetworkFallbackReason {
    WebrtcUnavailable,
    DirectFailed,
    DirectTimeout,
    DirectRecentlyFailed,
    TurnUnavailable,
    TurnFailed,
    TurnTimeout,
    PathUnverified,
}

/// Identities bound into the Noise prologue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteConnectionInfo {
    pub connection_id: String,
    pub local_device_id: String,
    pub remote_device_id: String,
}

/// Why a transport ended. `code` uses the protocol error vocabulary
/// (`CONNECTION_FAILED`, `CONNECTION_REPLACED`, `AUTH_INVALID`,
/// `TOKEN_EXPIRED`, `HOST_OFFLINE`, `SECURE_CHANNEL_FAILED`, ...).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteTransportClosed {
    pub code: String,
    pub message: String,
    pub retryable: bool,
    /// WebSocket close code when the Server closed the Control socket.
    pub close_code: Option<u16>,
}

impl RemoteTransportClosed {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        RemoteTransportClosed {
            code: code.into(),
            message: message.into(),
            retryable: true,
            close_code: None,
        }
    }
}

impl fmt::Display for RemoteTransportClosed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.close_code {
            Some(code) => write!(f, "RemoteTransportClosed({} ws={code}): {}", self.code, self.message),
            None => write!(f, "RemoteTransportClosed({}): {}", self.code, self.message),
        }
    }
}

/// Thrown while establishing a transport (Control handshake, connect
/// request). `code` as in [`RemoteTransportClosed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteTransportException {
    pub code: String,
    pub message: String,
    pub retryable: bool,
    pub close_code: Option<u16>,
}

impl RemoteTransportException {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        RemoteTransportException {
            code: code.into(),
            message: message.into(),
            retryable: true,
            close_code: None,
        }
    }
}

impl fmt::Display for RemoteTransportException {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RemoteTransportException({}): {}", self.code, self.message)
    }
}

impl std::error::Error for RemoteTransportException {}

pub type TransportResult<T> = Result<T, RemoteTransportException>;

/// Control-channel frame: `{v: 1, id, type, timestamp, payload}`.
#[derive(Debug, Clone, PartialEq)]
pub struct ControlFrame {
    pub id: String,
    pub type_: String,
    pub timestamp: i64,
    pub payload: Map<String, Value>,
}

impl ControlFrame {
    pub fn new(type_: impl Into<String>, payload: Map<String, Value>) -> Self {
        ControlFrame {
            id: crate::protocol::uuid_v7(),
            type_: type_.into(),
            timestamp: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0),
            payload,
        }
    }

    pub fn to_json(&self) -> Map<String, Value> {
        let mut map = Map::new();
        map.insert("v".into(), Value::Number(PROTOCOL_VERSION.into()));
        map.insert("id".into(), Value::String(self.id.clone()));
        map.insert("type".into(), Value::String(self.type_.clone()));
        map.insert("timestamp".into(), Value::Number(self.timestamp.into()));
        map.insert("payload".into(), Value::Object(self.payload.clone()));
        map
    }

    pub fn encode(&self) -> String {
        serde_json::to_string(&self.to_json()).expect("ControlFrame JSON encoding cannot fail")
    }

    pub fn decode(text: &str) -> ProtocolResult<Self> {
        let json = decode_wire_json(text)?;
        let map = json
            .as_object()
            .ok_or_else(|| ProtocolError::new("Control frame is not a JSON object."))?;
        if map.get("v").and_then(Value::as_i64) != Some(PROTOCOL_VERSION) {
            return Err(ProtocolError::with_code(
                "Unsupported Control frame version.",
                "UNSUPPORTED_VERSION",
            ));
        }
        let id = map
            .get("id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ProtocolError::new("Control frame id is required."))?;
        let type_ = map
            .get("type")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ProtocolError::new("Control frame type is required."))?;
        let timestamp = map
            .get("timestamp")
            .and_then(Value::as_i64)
            .filter(|t| *t > 0 && *t <= crate::protocol::MAX_SAFE_INTEGER)
            .ok_or_else(|| ProtocolError::new("Control frame timestamp is invalid."))?;
        let payload = map
            .get("payload")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        Ok(ControlFrame {
            id: id.to_string(),
            type_: type_.to_string(),
            timestamp,
            payload,
        })
    }
}

pub const CONTROL_FRAME_TYPES: [&str; 18] = [
    "hello",
    "hello.ack",
    "connect.request",
    "connect.incoming",
    "connect.accepted",
    "connect.rejected",
    "secure.handshake",
    "relay",
    "signal.offer",
    "signal.answer",
    "signal.ice",
    "transport.selected",
    "connection.lease.request",
    "connection.lease.ack",
    "connection.lease.close",
    "ping",
    "pong",
    "error",
];

/// One authorized Host connection's data plane plus handshake relay.
#[async_trait::async_trait]
pub trait SecureHandshakeTransport: Send + Sync {
    fn mode(&self) -> RemoteTransportMode;

    fn info(&self) -> Arc<RemoteConnectionInfo>;

    /// Registers the handlers. Frames that arrived earlier are delivered now,
    /// in order. `on_closed` fires once, unless `close` was called first.
    fn listen(
        &self,
        on_data: std::sync::Arc<dyn Fn(Vec<u8>, Option<u64>) + Send + Sync>,
        on_handshake: std::sync::Arc<dyn Fn(u32, Vec<u8>) + Send + Sync>,
        on_closed: std::sync::Arc<dyn Fn(RemoteTransportClosed) + Send + Sync>,
    );

    /// Sends Noise handshake message `step` (1 from the client).
    async fn send_handshake(&self, step: u32, data: &[u8]) -> TransportResult<()>;

    /// Sends one Noise transport message. `counter` is the Noise nonce it was
    /// encrypted with; the Relay frame carries it and the Host requires it to
    /// match its receive nonce.
    async fn send(&self, ciphertext: &[u8], counter: u64) -> TransportResult<()>;

    async fn close(&self);
}

/// Optional lifecycle hooks for transports with lease-backed Control recovery.
/// The secure-channel owner marks readiness only after registering its receiver.
pub trait LeaseAwareTransport: SecureHandshakeTransport {
    fn mark_secure_ready(&self);
    /// Check Control liveness on foreground/network kicks, independent of RPC
    /// traffic on a still healthy data plane.
    fn check_control_health(&self);
}

