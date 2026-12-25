//! Control-channel frames of ds-harness-remote protocol v1, ported from
//! `packages/dsh_remote`'s `protocol/control.dart`.
//!
//! Validates like upstream `parseControlFrame`: strict envelope, known
//! type, typed payload. Unknown payload fields are tolerated (they are
//! forward-compatible additions) and stripped; unknown envelope fields are
//! not.

use crate::protocol::{decode_wire_json, ProtocolError, ProtocolResult, MAX_SAFE_INTEGER, PROTOCOL_VERSION};

pub use crate::protocol::PROTOCOL_VERSION as _PROTOCOL_VERSION;
use crate::transport::ControlFrame;
use serde_json::{Map, Value};

pub const WEBRTC_RESUME_CAPABILITY: &str = "transport.webrtc.resume.v1";
pub const RELAY_RESUME_CAPABILITY: &str = "transport.relay.resume.v1";
pub const GATEWAY_DISCOVERY_CAPABILITY: &str = "gateway.discovery.v1";
pub const CONTROL_LEASE_MS: i64 = 300_000;

pub const MAX_CONTROL_FRAME_BYTES: usize = 64 * 1024;
pub const MAX_RELAY_FRAME_BYTES: usize = 1024 * 1024;
pub const MAX_REMOTE_CAPABILITY_ENTRIES: usize = 128;

pub const REMOTE_TRANSPORTS: [&str; 4] = ["lan", "p2p", "turn", "relay"];

/// Ownership, trust and permission refusals outrank a generic retryable flag.
pub const TERMINAL_CONNECT_CODES: [&str; 13] = [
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
];

/// Negotiated per-socket frame limits (`hello.ack`); both may only shrink
/// the v1 defaults.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ControlFrameLimits {
    pub max_control_frame_bytes: Option<usize>,
    pub max_relay_frame_bytes: Option<usize>,
}

/// Validates `input` like upstream `parseControlFrame`.
pub fn parse_control_frame(input: &Value) -> ProtocolResult<ControlFrame> {
    let Some(map) = input.as_object() else {
        return Err(ProtocolError::new("Control frame must be a JSON object."));
    };
    for key in map.keys() {
        if !matches!(key.as_str(), "v" | "id" | "type" | "timestamp" | "payload") {
            return Err(ProtocolError::new(format!(
                "Unexpected Control envelope field \"{key}\"."
            )));
        }
    }
    if map.get("v").and_then(Value::as_i64) != Some(PROTOCOL_VERSION) {
        return Err(ProtocolError::with_code(
            "Unsupported Control protocol version.",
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
        .filter(|t| crate::transport::CONTROL_FRAME_TYPES.contains(t))
        .ok_or_else(|| ProtocolError::new("Unknown Control frame type."))?;
    let timestamp = map
        .get("timestamp")
        .and_then(Value::as_i64)
        .filter(|t| *t > 0 && *t <= MAX_SAFE_INTEGER)
        .ok_or_else(|| {
            ProtocolError::new("Control frame timestamp must be a positive safe integer.")
        })?;
    if !map.contains_key("payload") {
        return Err(ProtocolError::new("Control frame payload is required."));
    }
    let payload = map
        .get("payload")
        .and_then(Value::as_object)
        .ok_or_else(|| ProtocolError::new(format!("{type_} payload must be an object.")))?;
    Ok(ControlFrame {
        id: id.to_string(),
        type_: type_.to_string(),
        timestamp,
        payload: parse_payload(type_, payload)?,
    })
}

/// Validates and encodes `frame`, enforcing the (negotiated) byte limit.
pub fn encode_control_frame(frame: &ControlFrame, limits: ControlFrameLimits) -> ProtocolResult<String> {
    if frame.id.is_empty() {
        return Err(ProtocolError::new("Control frame id is required."));
    }
    if !crate::transport::CONTROL_FRAME_TYPES.contains(&frame.type_.as_str()) {
        return Err(ProtocolError::new("Unknown Control frame type."));
    }
    if frame.timestamp <= 0 || frame.timestamp > MAX_SAFE_INTEGER {
        return Err(ProtocolError::new(
            "Control frame timestamp must be a positive safe integer.",
        ));
    }
    let payload = parse_payload(&frame.type_, &frame.payload)?;
    let mut envelope = Map::new();
    envelope.insert("v".into(), Value::Number(PROTOCOL_VERSION.into()));
    envelope.insert("id".into(), Value::String(frame.id.clone()));
    envelope.insert("type".into(), Value::String(frame.type_.clone()));
    envelope.insert("timestamp".into(), Value::Number(frame.timestamp.into()));
    envelope.insert("payload".into(), Value::Object(payload));
    let encoded = serde_json::to_string(&envelope).expect("ControlFrame encoding cannot fail");
    assert_size(encoded.len(), &frame.type_, limits)?;
    Ok(encoded)
}

/// Decodes one Control text frame, enforcing the (negotiated) byte limit.
pub fn decode_control_frame(data: &str, limits: ControlFrameLimits) -> ProtocolResult<ControlFrame> {
    if data.len() > MAX_RELAY_FRAME_BYTES {
        return Err(ProtocolError::with_code(
            "Control frame exceeds the Relay frame limit.",
            "FRAME_TOO_LARGE",
        ));
    }
    let json = decode_wire_json(data)?;
    let frame = parse_control_frame(&json)?;
    assert_size(data.len(), &frame.type_, limits)?;
    Ok(frame)
}

/// Validates and encodes a frame for the independent Relay data WebSocket.
/// Its envelope is the Control envelope with a free-form `type`; every frame
/// counts against the Relay limit.
pub fn encode_relay_data_frame(
    frame: &ControlFrame,
    limits: ControlFrameLimits,
) -> ProtocolResult<String> {
    if frame.id.is_empty()
        || frame.type_.is_empty()
        || frame.timestamp <= 0
        || frame.timestamp > MAX_SAFE_INTEGER
    {
        return Err(ProtocolError::new("Invalid Relay data frame."));
    }
    let payload = if frame.type_ == "relay" || frame.type_ == "secure.handshake" {
        parse_payload(&frame.type_, &frame.payload)?
    } else {
        frame.payload.clone()
    };
    let mut envelope = Map::new();
    envelope.insert("v".into(), Value::Number(PROTOCOL_VERSION.into()));
    envelope.insert("id".into(), Value::String(frame.id.clone()));
    envelope.insert("type".into(), Value::String(frame.type_.clone()));
    envelope.insert("timestamp".into(), Value::Number(frame.timestamp.into()));
    envelope.insert("payload".into(), Value::Object(payload));
    let encoded = serde_json::to_string(&envelope).expect("Relay frame encoding cannot fail");
    assert_size(encoded.len(), "relay", limits)?;
    Ok(encoded)
}

/// Decodes one Relay data text frame (`relay.ready`, `relay`,
/// `relay.detach`, `ping`, ...), checking the size before parsing.
pub fn decode_relay_data_frame(data: &str, limits: ControlFrameLimits) -> ProtocolResult<ControlFrame> {
    assert_size(data.len(), "relay", limits)?;
    let json = decode_wire_json(data)?;
    parse_relay_data_frame(&json)
}

fn parse_relay_data_frame(input: &Value) -> ProtocolResult<ControlFrame> {
    let Some(map) = input.as_object() else {
        return Err(ProtocolError::new("Invalid Relay data frame."));
    };
    let id = map.get("id").and_then(Value::as_str);
    let type_ = map.get("type").and_then(Value::as_str);
    let timestamp = map.get("timestamp").and_then(Value::as_i64);
    let payload = map.get("payload").and_then(Value::as_object);
    if map.len() != 5
        || map.get("v").and_then(Value::as_i64) != Some(PROTOCOL_VERSION)
        || !matches!(id, Some(s) if !s.is_empty())
        || !matches!(type_, Some(s) if !s.is_empty())
        || !matches!(timestamp, Some(t) if t > 0 && t <= MAX_SAFE_INTEGER)
        || payload.is_none()
    {
        return Err(ProtocolError::new("Invalid Relay data frame."));
    }
    let payload = if type_ == Some("relay") || type_ == Some("secure.handshake") {
        parse_payload(type_.unwrap(), payload.unwrap())?
    } else {
        payload.unwrap().clone()
    };
    Ok(ControlFrame {
        id: id.unwrap().to_string(),
        type_: type_.unwrap().to_string(),
        timestamp: timestamp.unwrap(),
        payload,
    })
}

fn assert_size(bytes: usize, type_: &str, limits: ControlFrameLimits) -> ProtocolResult<()> {
    let relay = type_ == "relay";
    let configured = if relay {
        limits.max_relay_frame_bytes
    } else {
        limits.max_control_frame_bytes
    };
    let maximum = if relay {
        MAX_RELAY_FRAME_BYTES
    } else {
        MAX_CONTROL_FRAME_BYTES
    };
    let limit = configured.map_or(maximum, |c| c.min(maximum));
    if limit == 0 {
        return Err(ProtocolError::new("Control frame limit is invalid."));
    }
    if bytes > limit {
        return Err(ProtocolError::with_code(
            if relay {
                "Relay frame exceeds its limit."
            } else {
                "Control frame exceeds its limit."
            },
            "FRAME_TOO_LARGE",
        ));
    }
    Ok(())
}

/// Highest version in both sets, or `None`.
pub fn select_protocol_version(offered: &[i64], supported: &[i64]) -> Option<i64> {
    offered
        .iter()
        .filter(|v| supported.contains(v))
        .copied()
        .max()
}

/// `supported` filtered to `offered`, in `supported` order.
pub fn select_capabilities(offered: &[String], supported: &[String]) -> Vec<String> {
    supported
        .iter()
        .filter(|cap| offered.contains(cap))
        .cloned()
        .collect()
}

/// Validates the Server's `hello.ack.capabilities` against what was offered.
/// A legacy Server omitting the field implies `transport.relay`.
pub fn accept_negotiated_capabilities(
    offered: &[String],
    negotiated: Option<&[String]>,
) -> ProtocolResult<Vec<String>> {
    let accepted: &[String] = match negotiated {
        Some(n) => n,
        None => return Ok(vec!["transport.relay".to_string()]),
    };
    if select_capabilities(accepted, offered).len() != accepted.len() {
        return Err(ProtocolError::new(
            "Server selected a capability that the peer did not offer.",
        ));
    }
    Ok(accepted.to_vec())
}

// ---------------------------------------------------------------------------
// Payload schemas

fn parse_payload(type_: &str, input: &Map<String, Value>) -> ProtocolResult<Map<String, Value>> {
    let mut p = input.clone();
    match type_ {
        "relay" => {
            non_empty(&p, "connectionId")?;
            non_empty(&p, "targetDeviceId")?;
            let counter = p
                .get("counter")
                .and_then(Value::as_i64)
                .filter(|c| *c >= 0 && *c <= MAX_SAFE_INTEGER)
                .ok_or_else(|| {
                    ProtocolError::new("counter must be a non-negative safe integer.")
                })?;
            base64_url(&p, "ciphertext")?;
            let mut out = Map::new();
            out.insert("connectionId".into(), p["connectionId"].clone());
            out.insert("targetDeviceId".into(), p["targetDeviceId"].clone());
            out.insert("counter".into(), Value::Number(counter.into()));
            out.insert("ciphertext".into(), p["ciphertext"].clone());
            Ok(out)
        }
        "hello" => {
            enum_check(&p, "role", &["host", "client"])?;
            non_empty(&p, "deviceId")?;
            non_empty(&p, "accessToken")?;
            let protocols = list_of(&p, "protocols")?;
            if protocols.is_empty()
                || protocols.len() > 16
                || protocols
                    .iter()
                    .any(|v| !v.as_i64().is_some_and(|n| n >= 0))
                || protocols.iter().collect::<std::collections::HashSet<_>>().len()
                    != protocols.len()
            {
                return Err(ProtocolError::new("hello.protocols is invalid."));
            }
            p.insert("protocols".into(), Value::Array(protocols));
            capabilities(&p, true)?;
            optional_string(&p, "clientVersion")?;
            optional_string(&p, "harnessVersion")?;
            if p.contains_key("recoveryTickets") {
                let tickets = list_of(&p, "recoveryTickets")?;
                if tickets.len() > 64
                    || tickets.iter().any(|v| !matches!(v, Value::String(s) if !s.is_empty() && s.len() <= 4096))
                {
                    return Err(ProtocolError::new("hello.recoveryTickets is invalid."));
                }
            }
            Ok(fields(&p, &[
                "recoveryTickets",
                "role",
                "deviceId",
                "accessToken",
                "protocols",
                "capabilities",
                "clientVersion",
                "harnessVersion",
            ]))
        }
        "hello.ack" => {
            if p.get("protocol").and_then(Value::as_i64) != Some(PROTOCOL_VERSION) {
                return Err(ProtocolError::with_code(
                    "hello.ack selected an unsupported protocol.",
                    "UNSUPPORTED_VERSION",
                ));
            }
            p.insert("protocol".into(), Value::Number(PROTOCOL_VERSION.into()));
            non_empty(&p, "serverVersion")?;
            non_empty(&p, "connectionSessionId")?;
            positive_int(&mut p, "heartbeatIntervalMs", None)?;
            positive_int(&mut p, "maxControlFrameBytes", Some(MAX_CONTROL_FRAME_BYTES as i64))?;
            positive_int(&mut p, "maxRelayFrameBytes", Some(MAX_RELAY_FRAME_BYTES as i64))?;
            capabilities(&p, false)?;
            optional_bool(&p, "webrtcEnabled")?;
            if p.contains_key("webrtcFallbackTimeoutMs") {
                positive_int(&mut p, "webrtcFallbackTimeoutMs", None)?;
            }
            Ok(fields(&p, &[
                "protocol",
                "serverVersion",
                "connectionSessionId",
                "heartbeatIntervalMs",
                "maxControlFrameBytes",
                "maxRelayFrameBytes",
                "capabilities",
                "webrtcEnabled",
                "webrtcFallbackTimeoutMs",
            ]))
        }
        "connect.request" => {
            non_empty(&p, "hostDeviceId")?;
            transports(&p)?;
            Ok(fields(&p, &["hostDeviceId", "preferredTransports"]))
        }
        "connect.incoming" => {
            non_empty(&p, "connectionId")?;
            non_empty(&p, "clientDeviceId")?;
            let key = p.get("clientIdentityKey").and_then(Value::as_str);
            if !matches!(key, Some(k) if is_identity_key(k)) {
                return Err(ProtocolError::new(
                    "connect.incoming.clientIdentityKey is not a canonical X25519 key.",
                ));
            }
            if p.get("authorization").and_then(Value::as_str) != Some("account") {
                return Err(ProtocolError::new(
                    "connect.incoming.authorization must be \"account\".",
                ));
            }
            transports(&p)?;
            recovery_tickets(&p)?;
            relay_assignment(&p)?;
            Ok(fields(&p, &[
                "relayRecoveryTicket",
                "recoveryTicket",
                "connectionId",
                "clientDeviceId",
                "clientIdentityKey",
                "authorization",
                "preferredTransports",
                "relayEndpoint",
                "relayTicket",
                "relayNodeId",
                "relayEpoch",
            ]))
        }
        "connect.accepted" => {
            non_empty(&p, "connectionId")?;
            recovery_tickets(&p)?;
            relay_assignment(&p)?;
            if p.contains_key("webrtcFallbackTimeoutMs") {
                positive_int(&mut p, "webrtcFallbackTimeoutMs", Some(2_147_483_647))?;
            }
            optional_bool(&p, "parallelConnections")?;
            Ok(fields(&p, &[
                "webrtcFallbackTimeoutMs",
                "parallelConnections",
                "relayRecoveryTicket",
                "recoveryTicket",
                "connectionId",
                "relayEndpoint",
                "relayTicket",
                "relayNodeId",
                "relayEpoch",
            ]))
        }
        "connect.rejected" => {
            non_empty(&p, "connectionId")?;
            optional_string(&p, "code")?;
            optional_string(&p, "message")?;
            Ok(fields(&p, &["connectionId", "code", "message"]))
        }
        "secure.handshake" => {
            non_empty(&p, "connectionId")?;
            non_empty(&p, "targetDeviceId")?;
            let step = p.get("step").and_then(Value::as_i64);
            if !matches!(step, Some(1) | Some(2)) {
                return Err(ProtocolError::new("secure.handshake.step must be 1 or 2."));
            }
            p.insert("step".into(), Value::Number(step.unwrap().into()));
            base64_url(&p, "data")?;
            Ok(fields(&p, &["connectionId", "targetDeviceId", "step", "data"]))
        }
        "signal.offer" | "signal.answer" => {
            non_empty(&p, "connectionId")?;
            non_empty(&p, "targetDeviceId")?;
            non_empty(&p, "sdp")?;
            Ok(fields(&p, &["connectionId", "targetDeviceId", "sdp"]))
        }
        "signal.ice" => {
            non_empty(&p, "connectionId")?;
            non_empty(&p, "targetDeviceId")?;
            let Some(candidate) = p.get("candidate").and_then(Value::as_object) else {
                return Err(ProtocolError::new("signal.ice.candidate must be an object."));
            };
            let ice = fields(candidate, &["candidate", "sdpMid", "sdpMLineIndex", "usernameFragment"]);
            optional_string(&ice, "candidate")?;
            optional_string_nullable(&ice, "sdpMid")?;
            optional_string_nullable(&ice, "usernameFragment")?;
            if ice.contains_key("sdpMLineIndex") {
                let index = ice.get("sdpMLineIndex").and_then(Value::as_i64);
                if !matches!(index, Some(n) if (0..=MAX_SAFE_INTEGER).contains(&n)) {
                    return Err(ProtocolError::new(
                        "sdpMLineIndex must be a non-negative safe integer.",
                    ));
                }
            }
            p.insert("candidate".into(), Value::Object(ice));
            Ok(fields(&p, &["connectionId", "targetDeviceId", "candidate"]))
        }
        "transport.selected" => {
            non_empty(&p, "connectionId")?;
            non_empty(&p, "targetDeviceId")?;
            enum_check(&p, "transport", &REMOTE_TRANSPORTS)?;
            if p.contains_key("turnNode") {
                non_empty_max(&p, "turnNode", 253)?;
            }
            Ok(fields(&p, &["connectionId", "targetDeviceId", "transport", "turnNode"]))
        }
        "connection.lease.request" | "connection.lease.ack" => {
            non_empty_max(&p, "connectionId", 128)?;
            non_empty_max(&p, "requestId", 128)?;
            non_empty_max(&p, "ticket", 4096)?;
            if type_ == "connection.lease.ack" {
                if p.get("leaseMs").and_then(Value::as_i64) != Some(CONTROL_LEASE_MS) {
                    return Err(ProtocolError::new("connection.lease.ack.leaseMs is invalid."));
                }
                p.insert("leaseMs".into(), Value::Number(CONTROL_LEASE_MS.into()));
                Ok(fields(&p, &["connectionId", "requestId", "ticket", "leaseMs"]))
            } else {
                Ok(fields(&p, &["connectionId", "requestId", "ticket"]))
            }
        }
        "connection.lease.close" => {
            non_empty_max(&p, "connectionId", 128)?;
            Ok(fields(&p, &["connectionId"]))
        }
        "ping" | "pong" => {
            non_empty(&p, "nonce")?;
            Ok(fields(&p, &["nonce"]))
        }
        "error" => {
            non_empty(&p, "code")?;
            non_empty(&p, "message")?;
            optional_bool(&p, "retryable")?;
            if p.contains_key("connectionId") {
                non_empty(&p, "connectionId")?;
            }
            Ok(fields(&p, &["code", "message", "retryable", "connectionId"]))
        }
        _ => Err(ProtocolError::new("Unknown Control frame type.")),
    }
}

fn fields(p: &Map<String, Value>, keys: &[&str]) -> Map<String, Value> {
    keys.iter()
        .filter_map(|key| p.get(*key).map(|v| ((*key).to_string(), v.clone())))
        .collect()
}

fn non_empty(p: &Map<String, Value>, key: &str) -> ProtocolResult<()> {
    non_empty_max(p, key, usize::MAX)
}

fn non_empty_max(p: &Map<String, Value>, key: &str, max: usize) -> ProtocolResult<()> {
    match p.get(key).and_then(Value::as_str) {
        Some(s) if !s.is_empty() && s.len() <= max => Ok(()),
        _ => Err(ProtocolError::new(format!(
            "{key} must be a non-empty string of at most {max} characters."
        ))),
    }
}

fn optional_string(p: &Map<String, Value>, key: &str) -> ProtocolResult<()> {
    if p.contains_key(key) && !matches!(p.get(key), Some(Value::String(_))) {
        return Err(ProtocolError::new(format!("{key} must be a string.")));
    }
    Ok(())
}

fn optional_string_nullable(p: &Map<String, Value>, key: &str) -> ProtocolResult<()> {
    if p.contains_key(key) && !matches!(p.get(key), Some(Value::String(_)) | Some(Value::Null)) {
        return Err(ProtocolError::new(format!("{key} must be a string.")));
    }
    Ok(())
}

fn optional_bool(p: &Map<String, Value>, key: &str) -> ProtocolResult<()> {
    if p.contains_key(key) && !matches!(p.get(key), Some(Value::Bool(_))) {
        return Err(ProtocolError::new(format!("{key} must be a boolean.")));
    }
    Ok(())
}

fn recovery_tickets(p: &Map<String, Value>) -> ProtocolResult<()> {
    for key in ["recoveryTicket", "relayRecoveryTicket"] {
        if p.contains_key(key) {
            non_empty_max(p, key, 4096)?;
        }
    }
    Ok(())
}

fn enum_check(p: &Map<String, Value>, key: &str, values: &[&str]) -> ProtocolResult<()> {
    if !matches!(p.get(key).and_then(Value::as_str), Some(v) if values.contains(&v)) {
        return Err(ProtocolError::new(format!(
            "{key} is not one of {values:?}."
        )));
    }
    Ok(())
}

fn positive_int(p: &mut Map<String, Value>, key: &str, max: Option<i64>) -> ProtocolResult<()> {
    let value = p
        .get(key)
        .and_then(Value::as_i64)
        .filter(|v| *v > 0 && *v <= MAX_SAFE_INTEGER && max.is_none_or(|m| *v <= m))
        .ok_or_else(|| {
            ProtocolError::new(format!(
                "{key} must be a positive integer{}",
                max.map(|m| format!(" ≤ {m}")).unwrap_or_default()
            ))
        })?;
    p.insert(key.into(), Value::Number(value.into()));
    Ok(())
}

fn list_of(p: &Map<String, Value>, key: &str) -> ProtocolResult<Vec<Value>> {
    p.get(key)
        .and_then(Value::as_array)
        .cloned()
        .ok_or_else(|| ProtocolError::new(format!("{key} must be an array.")))
}

fn capabilities(p: &Map<String, Value>, required: bool) -> ProtocolResult<()> {
    if !p.contains_key("capabilities") {
        if required {
            return Err(ProtocolError::new("capabilities is required."));
        }
        return Ok(());
    }
    let values = list_of(p, "capabilities")?;
    if values.len() > MAX_REMOTE_CAPABILITY_ENTRIES
        || values
            .iter()
            .any(|v| !matches!(v, Value::String(s) if !s.is_empty()))
        || values.iter().collect::<std::collections::HashSet<_>>().len() != values.len()
    {
        return Err(ProtocolError::new(format!(
            "capabilities must be at most {MAX_REMOTE_CAPABILITY_ENTRIES} unique non-empty strings."
        )));
    }
    Ok(())
}

fn transports(p: &Map<String, Value>) -> ProtocolResult<()> {
    let values = list_of(p, "preferredTransports")?;
    if values.is_empty()
        || values.len() > REMOTE_TRANSPORTS.len()
        || values
            .iter()
            .any(|v| !matches!(v, Value::String(s) if REMOTE_TRANSPORTS.contains(&s.as_str())))
    {
        return Err(ProtocolError::new("preferredTransports is invalid."));
    }
    Ok(())
}

fn base64_url(p: &Map<String, Value>, key: &str) -> ProtocolResult<()> {
    match p.get(key).and_then(Value::as_str) {
        Some(value) if is_canonical_base64_url(value) => Ok(()),
        _ => Err(ProtocolError::new(format!(
            "{key} must be canonical unpadded base64url."
        ))),
    }
}

fn is_canonical_base64_url(value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    let remainder = value.len() & 3;
    if remainder == 1 {
        return false;
    }
    if remainder != 0 {
        let last = value.as_bytes()[value.len() - 1];
        let value_of = |b: u8| -> Option<u8> {
            match b {
                b'A'..=b'Z' => Some(b - b'A'),
                b'a'..=b'z' => Some(b - b'a' + 26),
                b'0'..=b'9' => Some(b - b'0' + 52),
                b'-' => Some(62),
                b'_' => Some(63),
                _ => None,
            }
        };
        match value_of(last) {
            Some(v) if remainder == 2 && (v & 15) != 0 => return false,
            Some(v) if remainder == 3 && (v & 3) != 0 => return false,
            Some(_) => {}
            None => return false,
        }
    }
    value.bytes().all(|b| {
        matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_')
    })
}

/// Canonical 32-byte X25519 public key encoding: exactly 43 characters,
/// last char in the base64url set with the low bits zeroed.
fn is_identity_key(key: &str) -> bool {
    key.len() == 43
        && key
            .bytes()
            .all(|b| matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'))
        && matches!(key.as_bytes()[42], b'A' | b'E' | b'I' | b'M' | b'Q' | b'U' | b'Y' | b'c' | b'g' | b'k' | b'o' | b's' | b'w' | b'0' | b'4' | b'8')
}

fn relay_assignment(p: &Map<String, Value>) -> ProtocolResult<()> {
    if let Some(endpoint) = p.get("relayEndpoint").and_then(Value::as_str) {
        if !is_url(endpoint) {
            return Err(ProtocolError::new("relayEndpoint must be a URL."));
        }
    }
    if p.contains_key("relayTicket") {
        non_empty(p, "relayTicket")?;
    }
    if p.contains_key("relayNodeId") {
        non_empty(p, "relayNodeId")?;
    }
    if p.contains_key("relayEpoch") {
        let epoch = p.get("relayEpoch").and_then(Value::as_i64);
        if !matches!(epoch, Some(n) if (0..=MAX_SAFE_INTEGER).contains(&n)) {
            return Err(ProtocolError::new(
                "relayEpoch must be a non-negative safe integer.",
            ));
        }
    }
    Ok(())
}

fn is_url(value: &str) -> bool {
    let Some(scheme_end) = value.find("://") else {
        return false;
    };
    let scheme = &value[..scheme_end];
    if scheme.is_empty() || !scheme.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) {
        return false;
    }
    let rest = &value[scheme_end + 3..];
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    !authority.is_empty()
}
