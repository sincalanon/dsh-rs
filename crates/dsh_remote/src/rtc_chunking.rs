//! DataChannel chunking of upstream `packages/webrtc/src/rtc-chunking.ts`:
//! Noise ciphertext above 8 KiB travels as `RTCH` chunks (some Host WebRTC
//! stacks stall on large SCTP messages). Below Noise, above the DataChannel;
//! the wire format must match upstream byte for byte.
//! Ported from `packages/dsh_remote`'s `transport/rtc_chunking.dart`.

use std::collections::HashMap;
use std::fmt;
use std::time::{Duration, Instant};

pub const RTC_CHUNK_HEADER_BYTES: usize = 12;
pub const RTC_CHUNK_PAYLOAD_BYTES: usize = 8 * 1024;
pub const RTC_CHUNK_MAX_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
const MAX_TOTAL: u16 = (RTC_CHUNK_MAX_MESSAGE_BYTES / RTC_CHUNK_PAYLOAD_BYTES) as u16;
const MAX_IN_FLIGHT: usize = 8;
const MAX_ASSEMBLY_AGE: Duration = Duration::from_secs(30);
const MAGIC: &[u8; 4] = b"RTCH";

/// Thrown for a chunk sequence that must close the connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtcChunkError(pub String);

impl fmt::Display for RtcChunkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RtcChunkError: {}", self.0)
    }
}

impl std::error::Error for RtcChunkError {}

struct Assembly {
    total: u16,
    chunks: Vec<Vec<u8>>,
    bytes: usize,
    updated_at: Instant,
}

/// `RTCH` framing: `magic(4) messageId(u32) index(u16) total(u16) payload`,
/// big-endian. Messages up to 8 KiB go unchanged.
pub struct RtcChunkCodec {
    next_id: u32,
    assemblies: HashMap<u32, Assembly>,
}

impl Default for RtcChunkCodec {
    fn default() -> Self {
        Self::new()
    }
}

impl RtcChunkCodec {
    pub fn new() -> Self {
        RtcChunkCodec {
            next_id: 1,
            assemblies: HashMap::new(),
        }
    }

    pub fn encode(&mut self, data: &[u8]) -> Result<Vec<Vec<u8>>, RtcChunkError> {
        if data.len() <= RTC_CHUNK_PAYLOAD_BYTES {
            return Ok(vec![data.to_vec()]);
        }
        if data.len() > RTC_CHUNK_MAX_MESSAGE_BYTES {
            return Err(RtcChunkError(
                "WebRTC transport message exceeds the reassembly limit.".into(),
            ));
        }
        let id = self.next_id;
        self.next_id = if id == 0xffff_ffff { 1 } else { id + 1 };
        let total = data.len().div_ceil(RTC_CHUNK_PAYLOAD_BYTES);
        let mut frames = Vec::with_capacity(total);
        for index in 0..total {
            let start = index * RTC_CHUNK_PAYLOAD_BYTES;
            let length = (data.len() - start).min(RTC_CHUNK_PAYLOAD_BYTES);
            let mut frame = Vec::with_capacity(RTC_CHUNK_HEADER_BYTES + length);
            frame.extend_from_slice(MAGIC);
            frame.extend_from_slice(&id.to_be_bytes());
            frame.extend_from_slice(&(index as u16).to_be_bytes());
            frame.extend_from_slice(&(total as u16).to_be_bytes());
            frame.extend_from_slice(&data[start..start + length]);
            frames.push(frame);
        }
        Ok(frames)
    }

    /// The whole message once `frame` completes one, else `None`. Throws
    /// [`RtcChunkError`] for anything out of order, duplicated or oversized.
    pub fn decode(&mut self, frame: &[u8]) -> Result<Option<Vec<u8>>, RtcChunkError> {
        if !is_chunk(frame) {
            if frame.len() > RTC_CHUNK_MAX_MESSAGE_BYTES {
                return Err(RtcChunkError(
                    "WebRTC transport message exceeds the reassembly limit.".into(),
                ));
            }
            return Ok(Some(frame.to_vec()));
        }
        if frame.len() < RTC_CHUNK_HEADER_BYTES {
            return Err(RtcChunkError("WebRTC transport chunk header is invalid.".into()));
        }
        let id = u32::from_be_bytes([frame[4], frame[5], frame[6], frame[7]]);
        let index = u16::from_be_bytes([frame[8], frame[9]]);
        let total = u16::from_be_bytes([frame[10], frame[11]]);
        if id == 0 || !(2..=MAX_TOTAL).contains(&total) || index >= total {
            return Err(RtcChunkError(
                "WebRTC transport chunk metadata is invalid.".into(),
            ));
        }
        let chunk = &frame[RTC_CHUNK_HEADER_BYTES..];
        if chunk.len() > RTC_CHUNK_PAYLOAD_BYTES
            || (index < total - 1 && chunk.len() != RTC_CHUNK_PAYLOAD_BYTES)
            || (index == total - 1 && chunk.is_empty())
        {
            return Err(RtcChunkError(
                "WebRTC transport chunk length is invalid.".into(),
            ));
        }
        let now = Instant::now();
        self.assemblies
            .retain(|_, a| now.duration_since(a.updated_at) <= MAX_ASSEMBLY_AGE);
        if !self.assemblies.contains_key(&id) {
            if index != 0 || self.assemblies.len() >= MAX_IN_FLIGHT {
                return Err(RtcChunkError(
                    "WebRTC transport chunk sequence is invalid.".into(),
                ));
            }
            self.assemblies.insert(
                id,
                Assembly {
                    total,
                    chunks: Vec::new(),
                    bytes: 0,
                    updated_at: now,
                },
            );
        }
        let assembly = self.assemblies.get_mut(&id).unwrap();
        if assembly.total != total || index as usize != assembly.chunks.len() {
            self.assemblies.remove(&id);
            return Err(RtcChunkError(
                "WebRTC transport chunk sequence is invalid.".into(),
            ));
        }
        assembly.chunks.push(chunk.to_vec());
        assembly.bytes += chunk.len();
        assembly.updated_at = now;
        if assembly.chunks.len() < total as usize {
            return Ok(None);
        }
        let assembly = self.assemblies.remove(&id).unwrap();
        let mut message = Vec::with_capacity(assembly.bytes);
        for part in assembly.chunks {
            message.extend_from_slice(&part);
        }
        Ok(Some(message))
    }

    pub fn reset(&mut self) {
        self.next_id = 1;
        self.assemblies.clear();
    }
}

fn is_chunk(frame: &[u8]) -> bool {
    frame.len() >= MAGIC.len() && &frame[..MAGIC.len()] == MAGIC
}
