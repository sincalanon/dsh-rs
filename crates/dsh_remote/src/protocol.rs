//! Secure-channel plaintext: Remote messages and DSHF fragments, ported
//! from `packages/dsh_remote`'s `protocol/messages.dart`.
//!
//! Remote messages above 48 KiB are split into DSHF fragments before Noise
//! encryption:
//!
//! `DSHF` | version u8 (1) | messageId u32 | index u16 | total u16 |
//! totalBytes u32 | ≤ 48 KiB chunk, all big-endian. Fragments of one message
//! arrive contiguous and in order within one authenticated channel; any
//! duplicate, gap, length mismatch or over-limit size throws (close the
//! channel).

use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

/// Protocol version of the wire envelope (`{v: 1, id, type, timestamp, payload}`).
pub const PROTOCOL_VERSION: i64 = 1;
/// UTF-8 JSON limit for non-relay Control frames.
pub const MAX_CONTROL_FRAME_BYTES: usize = 64 * 1024;
/// UTF-8 JSON limit for `relay` Control frames and Relay data frames.
pub const MAX_RELAY_FRAME_BYTES: usize = 1024 * 1024;
/// `2^53 - 1`, the largest exactly-representable integer.
pub const MAX_SAFE_INTEGER: i64 = 9007199254740991;

/// Remote messages above this size are split into DSHF fragments before
/// Noise encryption.
pub const SECURE_FRAGMENT_CHUNK_BYTES: usize = 48 * 1024;
/// Limit before this Noise session has negotiated larger messages.
pub const MAX_SECURE_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
pub const LARGE_SECURE_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
const MAX_ASSEMBLY_BYTES: usize = 32 * 1024 * 1024;

const FRAGMENT_HEADER_BYTES: usize = 17;
const FRAGMENT_VERSION: u8 = 1;
const MAX_IN_FLIGHT_MESSAGES: usize = 8;
const FRAGMENT_MAGIC: &[u8; 4] = b"DSHF";
const BINARY_MAGIC: &[u8; 8] = b"DSHRD\x01\x00\x00";
const BINARY_PREFIX_BYTES: usize = 12;

pub const REMOTE_MESSAGE_TYPES: [&str; 4] = ["rpc.request", "rpc.response", "rpc.error", "event"];

/// Protocol-level refusal, mirroring Dart's `ProtocolError`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolError {
    pub message: String,
    pub code: Option<&'static str>,
}

impl ProtocolError {
    pub fn new(message: impl Into<String>) -> Self {
        ProtocolError {
            message: message.into(),
            code: None,
        }
    }

    pub fn with_code(message: impl Into<String>, code: &'static str) -> Self {
        ProtocolError {
            message: message.into(),
            code: Some(code),
        }
    }
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.code {
            Some(code) => write!(f, "ProtocolError({code}): {}", self.message),
            None => write!(f, "ProtocolError: {}", self.message),
        }
    }
}

impl std::error::Error for ProtocolError {}

pub type ProtocolResult<T> = Result<T, ProtocolError>;

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// RFC 9562 version-7 UUID, used for Remote message ids.
pub fn uuid_v7() -> String {
    let ms = now_ms();
    let mut bytes = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut bytes);
    for (i, byte) in bytes.iter_mut().take(6).enumerate() {
        *byte = ((ms >> (8 * (5 - i))) & 0xff) as u8;
    }
    bytes[6] = (bytes[6] & 0x0f) | 0x70;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

/// `{v: 1, id, type, timestamp, payload}`, only ever inside the Noise
/// channel.
#[derive(Debug, Clone, PartialEq)]
pub struct RemoteMessage {
    pub id: String,
    pub type_: String,
    pub timestamp: i64,
    pub payload: Value,
}

impl RemoteMessage {
    pub fn new(type_: impl Into<String>, payload: Value) -> Self {
        RemoteMessage {
            id: uuid_v7(),
            type_: type_.into(),
            timestamp: now_ms(),
            payload,
        }
    }

    pub fn rpc_request(method: impl Into<String>, params: Value) -> Self {
        RemoteMessage::new(
            "rpc.request",
            json!({"method": method.into(), "params": params}),
        )
    }

    pub fn to_json(&self) -> Map<String, Value> {
        let mut map = Map::new();
        map.insert("v".into(), Value::Number(PROTOCOL_VERSION.into()));
        map.insert("id".into(), Value::String(self.id.clone()));
        map.insert("type".into(), Value::String(self.type_.clone()));
        map.insert("timestamp".into(), Value::Number(self.timestamp.into()));
        map.insert("payload".into(), self.payload.clone());
        map
    }

    fn binary_result(&self) -> Option<&Map<String, Value>> {
        if self.type_ != "rpc.response" {
            return None;
        }
        let payload = self.payload.as_object()?;
        let result = payload.get("result")?.as_object()?;
        if result.get("kind")?.as_str() == Some("workspace.binary.chunk") {
            Some(result)
        } else {
            None
        }
    }

    fn check_binary_lengths(header: usize, data: usize) -> ProtocolResult<()> {
        if !(1..=4096).contains(&header) || !(1..=1024 * 1024).contains(&data) {
            return Err(ProtocolError::new("Invalid binary workspace chunk bounds."));
        }
        Ok(())
    }

    /// Encodes the message. Binary workspace responses carry the usual JSON
    /// envelope minus `data`, then the raw chunk (DSHRD v1 prefix + u32
    /// header length).
    pub fn encode(&self) -> ProtocolResult<Vec<u8>> {
        if let Some(result) = self.binary_result() {
            if let Some(Value::String(_)) = result.get("data") {
                // `data` is held as a raw byte string in the Rust port; see
                // `encode_with_data`.
            }
        }
        Ok(serde_json::to_string(&self.to_json())
            .expect("RemoteMessage JSON encoding cannot fail")
            .into_bytes())
    }

    /// Encodes a binary workspace response with raw chunk bytes.
    pub fn encode_with_data(&self, data: &[u8]) -> ProtocolResult<Vec<u8>> {
        let Some(result) = self.binary_result() else {
            return self.encode();
        };
        let mut metadata = result.clone();
        metadata.remove("data");
        let mut payload = self.payload.as_object().cloned().unwrap_or_default();
        payload.insert("result".into(), Value::Object(metadata));
        let mut envelope = self.to_json();
        envelope.insert("payload".into(), Value::Object(payload));
        let header = serde_json::to_string(&envelope)
            .expect("envelope encoding cannot fail")
            .into_bytes();
        Self::check_binary_lengths(header.len(), data.len())?;
        let mut frame = Vec::with_capacity(BINARY_PREFIX_BYTES + header.len() + data.len());
        frame.extend_from_slice(BINARY_MAGIC);
        frame.extend_from_slice(&(header.len() as u32).to_be_bytes());
        frame.extend_from_slice(&header);
        frame.extend_from_slice(data);
        Ok(frame)
    }

    /// Binary workspace responses carry the usual JSON envelope minus data,
    /// then the raw chunk. The returned message's `result.data` holds the
    /// raw chunk bytes as a JSON string of latin-1 code points (see
    /// `decode_binary_data`).
    pub fn decode(bytes: &[u8]) -> ProtocolResult<Self> {
        if bytes.is_empty() || bytes[0] != BINARY_MAGIC[0] {
            return Self::decode_json(bytes);
        }
        if bytes.len() < BINARY_PREFIX_BYTES || !constant_time_equals(&BINARY_MAGIC[..8], &bytes[..8]) {
            return Err(ProtocolError::new("Invalid binary workspace chunk prefix."));
        }
        let header_len = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
        let start = BINARY_PREFIX_BYTES + header_len;
        Self::check_binary_lengths(header_len, bytes.len().saturating_sub(start))?;
        let mut message = Self::decode_json(&bytes[BINARY_PREFIX_BYTES..start])?;
        let Some(result) = message.binary_result_mut() else {
            return Err(ProtocolError::new("Invalid binary workspace chunk header."));
        };
        if result.contains_key("data") {
            return Err(ProtocolError::new("Invalid binary workspace chunk header."));
        }
        // Store the raw chunk as a latin-1 string so callers can recover the
        // exact bytes with `decode_binary_data`.
        let data: String = bytes[start..]
            .iter()
            .map(|b| char::from(*b))
            .collect();
        result.insert("data".into(), Value::String(data));
        Ok(message)
    }

    fn binary_result_mut(&mut self) -> Option<&mut Map<String, Value>> {
        if self.type_ != "rpc.response" {
            return None;
        }
        let payload = self.payload.as_object_mut()?;
        let result = payload.get_mut("result")?.as_object_mut()?;
        if result.get("kind")?.as_str() == Some("workspace.binary.chunk") {
            Some(result)
        } else {
            None
        }
    }

    /// Recovers the raw chunk bytes stored by [`decode`](Self::decode).
    /// The chunk was stored as one `char` per byte (latin-1), so each
    /// character's code point is the original byte.
    pub fn decode_binary_data(&self) -> Option<Vec<u8>> {
        let data = self
            .payload
            .as_object()?
            .get("result")?
            .as_object()?
            .get("data")?
            .as_str()?;
        Some(data.chars().map(|c| c as u32 as u8).collect())
    }

    fn decode_json(bytes: &[u8]) -> ProtocolResult<Self> {
        let text = std::str::from_utf8(bytes)
            .map_err(|_| ProtocolError::new("Remote message is not valid UTF-8 JSON."))?;
        let json = decode_wire_json(text)?;
        let map = json
            .as_object()
            .ok_or_else(|| ProtocolError::new("Remote message is not a JSON object."))?;
        if map.get("v").and_then(Value::as_i64) != Some(PROTOCOL_VERSION) {
            return Err(ProtocolError::with_code(
                "Unsupported Remote message version.",
                "UNSUPPORTED_VERSION",
            ));
        }
        let id = map
            .get("id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ProtocolError::new("Remote message id is required."))?;
        let type_ = map
            .get("type")
            .and_then(Value::as_str)
            .filter(|t| REMOTE_MESSAGE_TYPES.contains(t))
            .ok_or_else(|| ProtocolError::new("Unknown Remote message type."))?;
        let timestamp = map
            .get("timestamp")
            .and_then(Value::as_i64)
            .filter(|t| *t > 0 && *t <= MAX_SAFE_INTEGER)
            .ok_or_else(|| ProtocolError::new("Remote message timestamp is invalid."))?;
        Ok(RemoteMessage {
            id: id.to_string(),
            type_: type_.to_string(),
            timestamp,
            payload: map.get("payload").cloned().unwrap_or(Value::Null),
        })
    }
}

/// `rpc.error` payload.
#[derive(Debug, Clone, PartialEq)]
pub struct RpcErrorPayload {
    pub request_id: String,
    pub code: String,
    pub message: String,
    pub retryable: Option<bool>,
    pub details: Option<Value>,
}

impl RpcErrorPayload {
    pub fn parse(input: &Value) -> ProtocolResult<Self> {
        let map = input
            .as_object()
            .ok_or_else(|| ProtocolError::new("rpc.error payload must be an object."))?;
        let request_id = map
            .get("requestId")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ProtocolError::new("rpc.error requestId is required."))?;
        let code = map
            .get("code")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ProtocolError::new("rpc.error code is required."))?;
        let message = map
            .get("message")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ProtocolError::new("rpc.error message is required."))?;
        if map.contains_key("retryable") && !matches!(map.get("retryable"), Some(Value::Bool(_))) {
            return Err(ProtocolError::new("rpc.error retryable must be a boolean."));
        }
        Ok(RpcErrorPayload {
            request_id: request_id.to_string(),
            code: code.to_string(),
            message: message.to_string(),
            retryable: map.get("retryable").and_then(Value::as_bool),
            details: map.get("details").cloned(),
        })
    }
}

struct Assembly {
    total: u16,
    total_bytes: usize,
    bytes: Vec<u8>,
    received: usize,
}

/// Splits plaintext before Noise encryption and reassembles it after
/// decryption. See the module docs for the DSHF frame layout.
pub struct SecureMessageCodec {
    next_message_id: u32,
    limit: usize,
    assemblies: HashMap<u32, Assembly>,
}

impl Default for SecureMessageCodec {
    fn default() -> Self {
        Self::new()
    }
}

impl SecureMessageCodec {
    pub fn new() -> Self {
        SecureMessageCodec {
            next_message_id: 1,
            limit: MAX_SECURE_MESSAGE_BYTES,
            assemblies: HashMap::new(),
        }
    }

    pub fn max_message_bytes(&self) -> usize {
        self.limit
    }

    pub fn enable_large_messages(&mut self) {
        self.limit = LARGE_SECURE_MESSAGE_BYTES;
    }

    pub fn encode(&mut self, message: &[u8]) -> ProtocolResult<Vec<Vec<u8>>> {
        if message.len() > self.limit {
            return Err(ProtocolError::with_code(
                "Secure message exceeds the reassembly limit.",
                "FRAME_TOO_LARGE",
            ));
        }
        if message.len() <= SECURE_FRAGMENT_CHUNK_BYTES {
            return Ok(vec![message.to_vec()]);
        }
        let message_id = self.next_message_id;
        self.next_message_id = if message_id == 0xffff_ffff { 1 } else { message_id + 1 };
        let total = message.len().div_ceil(SECURE_FRAGMENT_CHUNK_BYTES);
        let mut frames = Vec::with_capacity(total);
        for index in 0..total {
            let start = index * SECURE_FRAGMENT_CHUNK_BYTES;
            let end = (start + SECURE_FRAGMENT_CHUNK_BYTES).min(message.len());
            let mut frame = Vec::with_capacity(FRAGMENT_HEADER_BYTES + (end - start));
            frame.extend_from_slice(FRAGMENT_MAGIC);
            frame.push(FRAGMENT_VERSION);
            frame.extend_from_slice(&message_id.to_be_bytes());
            frame.extend_from_slice(&(index as u16).to_be_bytes());
            frame.extend_from_slice(&(total as u16).to_be_bytes());
            frame.extend_from_slice(&(message.len() as u32).to_be_bytes());
            frame.extend_from_slice(&message[start..end]);
            frames.push(frame);
        }
        Ok(frames)
    }

    /// Returns the complete message, or `None` while a fragmented message is
    /// still incomplete.
    pub fn decode(&mut self, frame: &[u8]) -> ProtocolResult<Option<Vec<u8>>> {
        if !is_fragment(frame) {
            if frame.len() > self.limit {
                return Err(ProtocolError::with_code(
                    "Secure message exceeds the reassembly limit.",
                    "FRAME_TOO_LARGE",
                ));
            }
            return Ok(Some(frame.to_vec()));
        }
        if frame.len() < FRAGMENT_HEADER_BYTES || frame[4] != FRAGMENT_VERSION {
            return Err(ProtocolError::new("Secure fragment header is invalid."));
        }
        let message_id = u32::from_be_bytes([frame[5], frame[6], frame[7], frame[8]]);
        let index = u16::from_be_bytes([frame[9], frame[10]]);
        let total = u16::from_be_bytes([frame[11], frame[12]]);
        let total_bytes = u32::from_be_bytes([frame[13], frame[14], frame[15], frame[16]]) as usize;
        if message_id == 0
            || total < 2
            || index >= total
            || total_bytes <= SECURE_FRAGMENT_CHUNK_BYTES
            || total_bytes > self.limit
            || total as usize != total_bytes.div_ceil(SECURE_FRAGMENT_CHUNK_BYTES)
        {
            return Err(ProtocolError::new("Secure fragment metadata is invalid."));
        }
        let remaining = total_bytes - index as usize * SECURE_FRAGMENT_CHUNK_BYTES;
        let expected = remaining.min(SECURE_FRAGMENT_CHUNK_BYTES);
        let chunk_length = frame.len() - FRAGMENT_HEADER_BYTES;
        if chunk_length != expected {
            return Err(ProtocolError::new("Secure fragment length is invalid."));
        }

        if !self.assemblies.contains_key(&message_id) {
            // Reserve declared lengths, not just the fragments received so far.
            let reserved = self
                .assemblies
                .values()
                .map(|a| a.total_bytes)
                .sum::<usize>()
                + total_bytes;
            if index != 0
                || self.assemblies.len() >= MAX_IN_FLIGHT_MESSAGES
                || reserved > MAX_ASSEMBLY_BYTES
            {
                return Err(ProtocolError::new("Secure fragment sequence is invalid."));
            }
            self.assemblies.insert(
                message_id,
                Assembly {
                    total,
                    total_bytes,
                    bytes: Vec::new(),
                    received: 0,
                },
            );
        }
        let assembly = self.assemblies.get_mut(&message_id).unwrap();
        let chunks_so_far = if assembly.received == 0 {
            0
        } else {
            assembly.received.div_ceil(SECURE_FRAGMENT_CHUNK_BYTES)
        };
        if assembly.total != total
            || assembly.total_bytes != total_bytes
            || index as usize != chunks_so_far
        {
            self.assemblies.remove(&message_id);
            return Err(ProtocolError::new("Secure fragment sequence is invalid."));
        }
        assembly.bytes.extend_from_slice(&frame[FRAGMENT_HEADER_BYTES..]);
        assembly.received += chunk_length;
        if (index as usize) + 1 < total as usize {
            return Ok(None);
        }
        let assembly = self.assemblies.remove(&message_id).unwrap();
        if assembly.received != assembly.total_bytes {
            return Err(ProtocolError::new("Secure message length is invalid."));
        }
        Ok(Some(assembly.bytes))
    }

    pub fn reset(&mut self) {
        self.next_message_id = 1;
        self.limit = MAX_SECURE_MESSAGE_BYTES;
        self.assemblies.clear();
    }
}

fn is_fragment(frame: &[u8]) -> bool {
    frame.len() >= FRAGMENT_MAGIC.len() && &frame[..FRAGMENT_MAGIC.len()] == FRAGMENT_MAGIC
}

fn constant_time_equals(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// `jsonDecode` for wire frames: also rejects an object that repeats a key,
/// including keys that only match once unescaped. `serde_json`'s default
/// parser keeps the last duplicate silently, so scan the raw text for
/// duplicate keys at each nesting level.
pub fn decode_wire_json(text: &str) -> ProtocolResult<Value> {
    let value: Value = serde_json::from_str(text)
        .map_err(|_| ProtocolError::new("Remote message is not valid UTF-8 JSON."))?;
    if has_duplicate_keys(text) {
        return Err(ProtocolError::new("Remote message has a duplicate JSON key."));
    }
    Ok(value)
}

fn has_duplicate_keys(text: &str) -> bool {
    // Stack of key sets per open object; `None` for arrays.
    let mut stack: Vec<Option<std::collections::HashSet<String>>> = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'{' => {
                stack.push(Some(std::collections::HashSet::new()));
                i += 1;
            }
            b'[' => {
                stack.push(None);
                i += 1;
            }
            b'}' | b']' => {
                stack.pop();
                i += 1;
            }
            b'"' => {
                // Parse one string literal (with escapes).
                let start = i;
                i += 1;
                let mut decoded = String::new();
                while i < bytes.len() {
                    match bytes[i] {
                        b'\\' if i + 1 < bytes.len() => {
                            let esc = bytes[i + 1];
                            match esc {
                                b'"' => decoded.push('"'),
                                b'\\' => decoded.push('\\'),
                                b'/' => decoded.push('/'),
                                b'b' => decoded.push('\u{0008}'),
                                b'f' => decoded.push('\u{000c}'),
                                b'n' => decoded.push('\n'),
                                b'r' => decoded.push('\r'),
                                b't' => decoded.push('\t'),
                                b'u' if i + 5 < bytes.len() => {
                                    if let Ok(cp) = u32::from_str_radix(
                                        std::str::from_utf8(&bytes[i + 2..i + 6]).unwrap_or(""),
                                        16,
                                    ) {
                                        decoded.push(char::from_u32(cp).unwrap_or('\u{fffd}'));
                                    }
                                    i += 4;
                                }
                                _ => {}
                            }
                            i += 2;
                        }
                        b'"' => {
                            i += 1;
                            break;
                        }
                        _ => {
                            // Copy a UTF-8 chunk up to the next special byte.
                            let mut j = i;
                            while j < bytes.len() && bytes[j] != b'\\' && bytes[j] != b'"' {
                                j += 1;
                            }
                            decoded.push_str(&text[i..j]);
                            i = j;
                        }
                    }
                }
                // A string followed (after whitespace) by `:` is an object key.
                let mut k = i;
                while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                    k += 1;
                }
                if k < bytes.len() && bytes[k] == b':' {
                    if let Some(Some(keys)) = stack.last_mut() {
                        if !keys.insert(decoded) {
                            return true;
                        }
                    }
                }
                let _ = start;
            }
            _ => i += 1,
        }
    }
    false
}
