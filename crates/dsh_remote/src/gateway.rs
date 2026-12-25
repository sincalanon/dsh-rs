//! The desktop gateway: one encrypted connection to a computer over a
//! reliable byte stream (TCP on the LAN, a zero-knowledge WebSocket relay
//! otherwise), Noise IK, then multiplexed streams with flow control.
//! Ported from `packages/dsh_remote`'s `gateway/`.
//!
//! Protocol: u16 big-endian length-prefixed frames; Noise IK with prologue
//! `dsh-go-gateway/1`; plaintext frames are `type u8 | streamId u32 BE |
//! content` (open/data/end/reset/credit/ping/pong). Client stream ids are
//! odd, host stream ids even. Flow control: 256 KiB initial credit, 16 KiB
//! chunks, 32 KiB credit batches.
//!
//! Not yet ported: LAN discovery (UDP broadcast), P2P upgrade over WebRTC,
//! the relay channel's ICE server parsing is included; `dsh_web` and
//! `session_transfer` are separate modules.

use crate::crypto::{X25519KeyPair, NoiseIkSession, NoiseRole};

pub use crate::peer_connection::RemoteIceServer;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{broadcast, mpsc, oneshot};

pub const GATEWAY_DISCOVERY_PORT: u16 = 47115;
const GATEWAY_PROLOGUE: &[u8] = b"dsh-go-gateway/1";
const INITIAL_CREDIT: u32 = 256 << 10;
const CHUNK: usize = 16 << 10;
const CREDIT_BATCH: u32 = 32 << 10;

/// A refusal or a break: `code` is `unknown`, `expired`, `version` (the host
/// said so), or `handshake`, `closed`, `timeout`, `reset`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayException {
    pub code: String,
    pub message: String,
}

impl GatewayException {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        GatewayException {
            code: code.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for GatewayException {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.message.is_empty() {
            write!(f, "GatewayException({})", self.code)
        } else {
            write!(f, "GatewayException({}): {}", self.code, self.message)
        }
    }
}

impl std::error::Error for GatewayException {}

pub type GatewayResult<T> = Result<T, GatewayException>;

/// This device's long-term key: its identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayIdentity {
    /// base64url.
    pub private_key: String,
    pub public_key: String,
}

impl GatewayIdentity {
    pub fn generate() -> Self {
        let pair = X25519KeyPair::generate();
        GatewayIdentity {
            private_key: pair.private_key_base64url(),
            public_key: pair.public_key_base64url(),
        }
    }
}

/// What the host says of itself in its handshake answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayHostInfo {
    pub name: String,
    pub id: String,
    pub platform: String,
    pub version: String,
    /// For the host's HTTP interface; it only travels inside the encrypted connection.
    pub token: String,
    /// Capabilities advertised by the host in its handshake reply (e.g. `['p2p']`).
    pub caps: Vec<String>,
    /// Optional STUN/TURN servers advertised by the host for WebRTC P2P upgrade.
    pub ice_servers: Vec<RemoteIceServer>,
}

impl GatewayHostInfo {
    pub fn supports_p2p(&self) -> bool {
        self.caps.iter().any(|c| c == "p2p")
    }
}


/// Parses a JSON `iceServers` array (`[{urls: string|string[], username?,
/// credential?}]`) into [`RemoteIceServer`] entries, skipping malformed items.
pub fn parse_gateway_ice_servers(raw: &Value) -> Vec<RemoteIceServer> {
    let Some(items) = raw.as_array() else {
        return Vec::new();
    };
    let mut result = Vec::new();
    for item in items {
        let Some(map) = item.as_object() else {
            continue;
        };
        let urls: Vec<String> = match map.get("urls") {
            Some(Value::String(s)) => {
                let trimmed = s.trim();
                if is_ice_scheme(trimmed) {
                    vec![trimmed.to_string()]
                } else {
                    Vec::new()
                }
            }
            Some(Value::Array(list)) => list
                .iter()
                .filter_map(|entry| {
                    entry.as_str().and_then(|s| {
                        let trimmed = s.trim();
                        is_ice_scheme(trimmed).then(|| trimmed.to_string())
                    })
                })
                .collect(),
            _ => continue,
        };
        if urls.is_empty() {
            continue;
        }
        let username = map
            .get("username")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let credential = map
            .get("credential")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        result.push(RemoteIceServer {
            urls,
            username,
            credential,
        });
    }
    result
}

fn is_ice_scheme(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    lower.starts_with("stun:") || lower.starts_with("stuns:") || lower.starts_with("turn:") || lower.starts_with("turns:")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GatewayTimings {
    pub handshake: Duration,
    /// Without any message for this long a ping goes out.
    pub ping_after: Duration,
    /// Without any answer to it for this long the connection is given up.
    pub dead_after: Duration,
}

impl Default for GatewayTimings {
    fn default() -> Self {
        GatewayTimings {
            handshake: Duration::from_secs(10),
            ping_after: Duration::from_secs(20),
            dead_after: Duration::from_secs(20),
        }
    }
}

/// The reliable byte stream the gateway runs over: a TCP socket on the
/// local network now, a P2P or relay stream later. Everything above it
/// stays the same.
#[async_trait::async_trait]
pub trait GatewayByteChannel: Send + Sync {
    /// Inbound bytes.
    fn input(&self) -> mpsc::UnboundedReceiver<Vec<u8>>;
    fn write(&self, bytes: &[u8]);
    /// Sends what is written, then ends the stream.
    async fn close(&self);
    fn destroy(&self);
}

/// Cuts a byte stream into the `u16` big-endian length-prefixed messages the
/// gateway sends.
#[derive(Default)]
pub struct GatewayFrameReader {
    pending: Vec<u8>,
}

impl GatewayFrameReader {
    /// Adds `chunk` and returns the messages it completes.
    pub fn add(&mut self, chunk: &[u8]) -> Vec<Vec<u8>> {
        self.pending.extend_from_slice(chunk);
        let mut out = Vec::new();
        let mut at = 0;
        while self.pending.len() - at >= 2 {
            let length = ((self.pending[at] as usize) << 8) | self.pending[at + 1] as usize;
            if self.pending.len() - at - 2 < length {
                break;
            }
            out.push(self.pending[at + 2..at + 2 + length].to_vec());
            at += 2 + length;
        }
        self.pending.drain(..at);
        out
    }
}

/// `message` with its length in front.
pub fn gateway_frame(message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(message.len() + 2);
    out.push((message.len() >> 8) as u8);
    out.push((message.len() & 0xff) as u8);
    out.extend_from_slice(message);
    out
}

/// TCP byte channel.
pub struct SocketGatewayChannel {
    writer: Arc<tokio::sync::Mutex<tokio::net::tcp::OwnedWriteHalf>>,
    inbound: Mutex<Option<mpsc::UnboundedReceiver<Vec<u8>>>>,
    closed: AtomicBool,
}

impl SocketGatewayChannel {
    pub async fn connect(host: &str, port: u16, timeout: Duration) -> GatewayResult<Arc<Self>> {
        let addr = format!("{host}:{port}");
        let stream = tokio::time::timeout(timeout, tokio::net::TcpStream::connect(&addr))
            .await
            .map_err(|_| GatewayException::new("unreachable", "gateway connect timed out"))?
            .map_err(|e| GatewayException::new("unreachable", format!("gateway connect failed: {e}")))?;
        let _ = stream.set_nodelay(true);
        let (read_half, write_half) = stream.into_split();
        let (tx, inbound) = mpsc::unbounded_channel::<Vec<u8>>();
        tokio::spawn(async move {
            let mut reader = read_half;
            let mut buf = [0u8; 8192];
            loop {
                match reader.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if tx.send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                }
            }
        });
        Ok(Arc::new(SocketGatewayChannel {
            writer: Arc::new(tokio::sync::Mutex::new(write_half)),
            inbound: Mutex::new(Some(inbound)),
            closed: AtomicBool::new(false),
        }))
    }
}

#[async_trait::async_trait]
impl GatewayByteChannel for SocketGatewayChannel {
    fn input(&self) -> mpsc::UnboundedReceiver<Vec<u8>> {
        self.inbound
            .lock()
            .unwrap()
            .take()
            .expect("SocketGatewayChannel input already taken")
    }

    fn write(&self, bytes: &[u8]) {
        let writer = self.writer.clone();
        let bytes = bytes.to_vec();
        tokio::spawn(async move {
            let mut guard = writer.lock().await;
            let _ = guard.write_all(&bytes).await;
            let _ = guard.flush().await;
        });
    }

    async fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        let mut guard = self.writer.lock().await;
        let _ = guard.shutdown().await;
    }

    fn destroy(&self) {
        self.closed.store(true, Ordering::SeqCst);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FrameType {
    Open = 0,
    Data = 1,
    End = 2,
    Reset = 3,
    Credit = 4,
    Ping = 5,
    Pong = 6,
}

struct SessionInner {
    noise: Mutex<Option<NoiseIkSession>>,
    streams: Mutex<HashMap<u32, Arc<GatewayStream>>>,
    closed: AtomicBool,
    next_id: Mutex<u32>,
    last_activity: Mutex<std::time::Instant>,
}

pub struct GatewaySession {
    channel: Arc<dyn GatewayByteChannel>,
    inner: Arc<SessionInner>,
    pub host: GatewayHostInfo,
    timings: GatewayTimings,
    incoming: broadcast::Sender<Arc<GatewayStream>>,
}

impl GatewaySession {
    /// Connects over `channel`: the handshake, and the host's answer.
    /// `host_key` is the public key the host is known by; a different host
    /// fails it. `pair` is a pairing secret on first contact.
    ///
    /// When `can_commit` is provided, it is invoked synchronously right
    /// before the activating ping frame is sent; returning `false` aborts
    /// and destroys `channel` without sending the ping.
    #[allow(clippy::too_many_arguments)]
    pub async fn connect(
        channel: Arc<dyn GatewayByteChannel>,
        identity: &GatewayIdentity,
        host_key: &str,
        name: &str,
        platform: &str,
        pair: Option<&str>,
        caps: &[String],
        timings: GatewayTimings,
        can_commit: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    ) -> GatewayResult<Arc<Self>> {
        let mut noise = NoiseIkSession::new(
            NoiseRole::Initiator,
            &identity.private_key,
            &identity.public_key,
            host_key,
            GATEWAY_PROLOGUE,
            None,
        )
        .map_err(|e| GatewayException::new("handshake", e.code))?;
        let mut request = serde_json::Map::new();
        request.insert("v".into(), Value::Number(1.into()));
        request.insert("name".into(), Value::String(name.into()));
        request.insert("platform".into(), Value::String(platform.into()));
        if let Some(pair) = pair {
            request.insert("pair".into(), Value::String(pair.into()));
        }
        if !caps.is_empty() {
            request.insert(
                "caps".into(),
                Value::Array(caps.iter().map(|c| Value::String(c.clone())).collect()),
            );
        }
        let first = noise
            .write_handshake(&serde_json::to_vec(&Value::Object(request)).unwrap())
            .map_err(|e| GatewayException::new("handshake", e.code))?;
        channel.write(&gateway_frame(&first));

        let mut reader = GatewayFrameReader::default();
        let mut inbound = channel.input();
        let reply = loop {
            match tokio::time::timeout(timings.handshake, inbound.recv()).await {
                Ok(Some(chunk)) => {
                    if let Some(message) = reader.add(&chunk).into_iter().next() {
                        break message;
                    }
                }
                Ok(None) => {
                    channel.destroy();
                    return Err(GatewayException::new("closed", "closed during handshake"));
                }
                Err(_) => {
                    channel.destroy();
                    return Err(GatewayException::new(
                        "timeout",
                        "no answer to the handshake",
                    ));
                }
            }
        };
        let answer = noise
            .read_handshake(&reply)
            .map_err(|e| GatewayException::new("handshake", e.code))?;
        let info: Value = serde_json::from_slice(&answer)
            .map_err(|_| GatewayException::new("handshake", "unreadable answer"))?;
        let Some(info) = info.as_object() else {
            channel.destroy();
            return Err(GatewayException::new("handshake", "unreadable answer"));
        };
        if let Some(error) = info.get("error").and_then(Value::as_str) {
            channel.destroy();
            return Err(GatewayException::new(error, ""));
        }
        if info.get("v").and_then(Value::as_i64) != Some(1) {
            channel.destroy();
            return Err(GatewayException::new("version", ""));
        }
        if let Some(can_commit) = can_commit {
            if !can_commit() {
                channel.destroy();
                return Err(GatewayException::new(
                    "cancelled",
                    "session superseded before activation",
                ));
            }
        }
        let host_caps: Vec<String> = info
            .get("caps")
            .and_then(Value::as_array)
            .map(|list| {
                list.iter()
                    .filter_map(|v| v.as_str().filter(|s| !s.is_empty()).map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let host = GatewayHostInfo {
            name: info.get("name").and_then(Value::as_str).unwrap_or("").to_string(),
            id: info.get("id").and_then(Value::as_str).unwrap_or("").to_string(),
            platform: info
                .get("platform")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            version: info
                .get("version")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            token: info.get("token").and_then(Value::as_str).unwrap_or("").to_string(),
            caps: host_caps,
            ice_servers: parse_gateway_ice_servers(
                info.get("iceServers").unwrap_or(&Value::Null),
            ),
        };
        let (incoming, _) = broadcast::channel(16);
        let session = Arc::new(GatewaySession {
            channel: channel.clone(),
            inner: Arc::new(SessionInner {
                noise: Mutex::new(Some(noise)),
                streams: Mutex::new(HashMap::new()),
                closed: AtomicBool::new(false),
                next_id: Mutex::new(1),
                last_activity: Mutex::new(std::time::Instant::now()),
            }),
            host,
            timings,
            incoming,
        });
        session.watch();
        // The host counts the connection as up once a message decrypts: a
        // replayed hello cannot.
        session.send(FrameType::Ping, 0, &[]);
        // Start the inbound pump now that the session exists, continuing
        // with the same frame reader state.
        session.pump_with(inbound, reader);
        Ok(session)
    }

    /// Streams the host opens (even numbers).
    pub fn incoming(&self) -> broadcast::Receiver<Arc<GatewayStream>> {
        self.incoming.subscribe()
    }

    pub fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::SeqCst)
    }

    /// Opens a stream to `service`: `agents`, `dsh` or `hive`.
    pub fn open(self: &Arc<Self>, service: &str) -> GatewayResult<Arc<GatewayStream>> {
        if self.is_closed() {
            return Err(GatewayException::new("closed", ""));
        }
        let id = {
            let mut next = self.inner.next_id.lock().unwrap();
            let id = *next;
            *next += 2;
            id
        };
        let stream = Arc::new(GatewayStream::new(self.clone(), id, service.to_string()));
        self.inner.streams.lock().unwrap().insert(id, stream.clone());
        self.send(
            FrameType::Open,
            id,
            &serde_json::to_vec(&json!({"service": service})).unwrap(),
        );
        Ok(stream)
    }

    pub async fn close(self: &Arc<Self>) {
        if self.inner.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        let streams: Vec<_> = self.inner.streams.lock().unwrap().drain().map(|(_, s)| s).collect();
        for stream in streams {
            stream.broke(GatewayException::new("closed", ""), true);
        }
        self.channel.close().await;
    }


    fn send(&self, type_: FrameType, stream_id: u32, content: &[u8]) {
        if self.inner.closed.load(Ordering::SeqCst) {
            return;
        }
        let mut plain = Vec::with_capacity(5 + content.len());
        plain.push(type_ as u8);
        plain.extend_from_slice(&stream_id.to_be_bytes());
        plain.extend_from_slice(content);
        let mut guard = self.inner.noise.lock().unwrap();
        if let Some(noise) = guard.as_mut() {
            if let Ok(ciphertext) = noise.encrypt(&plain) {
                self.channel.write(&gateway_frame(&ciphertext));
            }
        }
    }

    fn watch(self: &Arc<Self>) {
        let this = self.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(this.timings.ping_after);
            ticker.tick().await; // skip the immediate first tick
            loop {
                ticker.tick().await;
                if this.is_closed() {
                    return;
                }
                let idle = this.inner.last_activity.lock().unwrap().elapsed();
                if idle >= this.timings.ping_after {
                    this.send(FrameType::Ping, 0, &[]);
                    let dead_at = std::time::Instant::now() + this.timings.dead_after;
                    loop {
                        if this.is_closed() {
                            return;
                        }
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        if this.inner.last_activity.lock().unwrap().elapsed() < this.timings.dead_after {
                            break;
                        }
                        if std::time::Instant::now() >= dead_at {
                            this.finish(GatewayException::new(
                                "timeout",
                                "the host went quiet",
                            ));
                            return;
                        }
                    }
                }
            }
        });
    }

    fn pump_with(
        self: &Arc<Self>,
        mut inbound: mpsc::UnboundedReceiver<Vec<u8>>,
        mut reader: GatewayFrameReader,
    ) {
        let this = self.clone();
        tokio::spawn(async move {
            while let Some(chunk) = inbound.recv().await {
                for message in reader.add(&chunk) {
                    this.on_message(&message);
                }
            }
            this.finish(GatewayException::new("closed", ""));
        });
    }

    fn on_message(self: &Arc<Self>, message: &[u8]) {
        if self.is_closed() {
            return;
        }
        let plain = {
            let mut guard = self.inner.noise.lock().unwrap();
            match guard.as_mut().and_then(|noise| noise.decrypt(message).ok()) {
                Some(plain) => plain,
                None => {
                    self.finish(GatewayException::new("handshake", "decrypt failed"));
                    return;
                }
            }
        };
        *self.inner.last_activity.lock().unwrap() = std::time::Instant::now();
        if plain.len() < 5 {
            return;
        }
        let Ok(type_) = FrameType::from_u8(plain[0]) else {
            return;
        };
        let id = u32::from_be_bytes([plain[1], plain[2], plain[3], plain[4]]);
        let content = &plain[5..];
        match type_ {
            FrameType::Ping => self.send(FrameType::Pong, 0, &[]),
            FrameType::Pong => {}
            FrameType::Open => {
                if id % 2 == 1 || self.inner.streams.lock().unwrap().contains_key(&id) {
                    return;
                }
                let service = serde_json::from_slice::<Value>(content)
                    .ok()
                    .and_then(|v| v.get("service").and_then(Value::as_str).map(str::to_string))
                    .unwrap_or_default();
                let stream = Arc::new(GatewayStream::new(self.clone(), id, service));
                self.inner.streams.lock().unwrap().insert(id, stream.clone());
                let _ = self.incoming.send(stream);
            }
            FrameType::Data => {
                if let Some(stream) = self.inner.streams.lock().unwrap().get(&id).cloned() {
                    stream.received(content);
                }
            }
            FrameType::End => {
                if let Some(stream) = self.inner.streams.lock().unwrap().get(&id).cloned() {
                    stream.remote_ended();
                }
            }
            FrameType::Reset => {
                if let Some(stream) = self.inner.streams.lock().unwrap().get(&id).cloned() {
                    stream.remote_reset(String::from_utf8_lossy(content).into_owned());
                }
            }
            FrameType::Credit => {
                if content.len() == 4 {
                    let amount = u32::from_be_bytes([content[0], content[1], content[2], content[3]]);
                    if let Some(stream) = self.inner.streams.lock().unwrap().get(&id).cloned() {
                        stream.credit(amount);
                    }
                }
            }
        }
    }

    fn finish(self: &Arc<Self>, reason: GatewayException) {
        if self.inner.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        let streams: Vec<_> = self.inner.streams.lock().unwrap().drain().map(|(_, s)| s).collect();
        for stream in streams {
            stream.broke(reason.clone(), false);
        }
        self.channel.destroy();
    }
}

impl FrameType {
    fn from_u8(byte: u8) -> Result<Self, ()> {
        match byte {
            0 => Ok(FrameType::Open),
            1 => Ok(FrameType::Data),
            2 => Ok(FrameType::End),
            3 => Ok(FrameType::Reset),
            4 => Ok(FrameType::Credit),
            5 => Ok(FrameType::Ping),
            6 => Ok(FrameType::Pong),
            _ => Err(()),
        }
    }
}

/// One logical connection inside a [`GatewaySession`], with its own flow control.
type StreamDoneSender = oneshot::Sender<Result<(), GatewayException>>;

pub struct GatewayStream {
    session: Arc<GatewaySession>,
    pub id: u32,
    pub service: String,
    data_tx: mpsc::UnboundedSender<Vec<u8>>,
    pub data: Mutex<Option<mpsc::UnboundedReceiver<Vec<u8>>>>,
    send_credit: Mutex<u32>,
    unreturned: Mutex<u32>,
    waiting: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    local_done: AtomicBool,
    remote_done: AtomicBool,
    gone: AtomicBool,
    ended: Arc<tokio::sync::Mutex<Option<StreamDoneSender>>>,

}

impl GatewayStream {
    fn new(session: Arc<GatewaySession>, id: u32, service: String) -> Self {
        let (data_tx, data_rx) = mpsc::unbounded_channel();
        GatewayStream {
            session,
            id,
            service,
            data_tx,
            data: Mutex::new(Some(data_rx)),
            send_credit: Mutex::new(INITIAL_CREDIT),
            unreturned: Mutex::new(0),
            waiting: Mutex::new(None),
            local_done: AtomicBool::new(false),
            remote_done: AtomicBool::new(false),
            gone: AtomicBool::new(false),
            ended: Arc::new(tokio::sync::Mutex::new(None)),
        }
    }

    /// Completes when both sides are finished, or errors when the stream was
    /// reset or the connection broke.
    pub async fn done(&self) -> Result<(), GatewayException> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        *self.ended.lock().await = Some(tx);
        rx.await.unwrap_or(Err(GatewayException::new("closed", "stream closed")))
    }

    /// What the other side sends; reading it gives credit back, so a slow
    /// reader slows the sender of this stream and no other.
    pub fn take_data(&self) -> Option<mpsc::UnboundedReceiver<Vec<u8>>> {
        self.data.lock().unwrap().take()
    }

    fn credit(&self, more: u32) {
        *self.send_credit.lock().unwrap() += more;
        if let Some(tx) = self.waiting.lock().unwrap().take() {
            let _ = tx.send(());
        }
    }

    fn received(&self, bytes: &[u8]) {
        if self.remote_done.load(Ordering::SeqCst) {
            return;
        }
        let _ = self.data_tx.send(bytes.to_vec());
        self.consumed(bytes.len() as u32);
    }

    fn consumed(&self, count: u32) {
        let mut unreturned = self.unreturned.lock().unwrap();
        *unreturned += count;
        if *unreturned < CREDIT_BATCH || self.gone.load(Ordering::SeqCst) {
            return;
        }
        let back = unreturned.to_be_bytes();
        *unreturned = 0;
        drop(unreturned);
        self.session.send(FrameType::Credit, self.id, &back);
    }

    /// Sends `bytes`, waiting for credit when the other side has not taken
    /// what was sent.
    pub async fn write(&self, bytes: &[u8]) -> GatewayResult<()> {
        let mut at = 0;
        while at < bytes.len() {
            if self.gone.load(Ordering::SeqCst) || self.local_done.load(Ordering::SeqCst) {
                return Err(GatewayException::new("closed", "stream closed"));
            }
            if *self.send_credit.lock().unwrap() == 0 {
                let (tx, rx) = tokio::sync::oneshot::channel();
                *self.waiting.lock().unwrap() = Some(tx);
                if rx.await.is_err() {
                    return Err(GatewayException::new("closed", "stream closed"));
                }
                continue;
            }
            let count = CHUNK.min(*self.send_credit.lock().unwrap() as usize).min(bytes.len() - at);
            *self.send_credit.lock().unwrap() -= count as u32;
            self.session.send(FrameType::Data, self.id, &bytes[at..at + count]);
            at += count;
        }
        Ok(())
    }

    /// This side has nothing more to say.
    pub fn end(&self) {
        if self.gone.load(Ordering::SeqCst) || self.local_done.load(Ordering::SeqCst) {
            return;
        }
        self.local_done.store(true, Ordering::SeqCst);
        self.session.send(FrameType::End, self.id, &[]);
        self.settle();
    }

    /// Gives the stream up; `reason` goes to the other side.
    pub fn reset(&self, reason: &str) {
        if self.gone.load(Ordering::SeqCst) {
            return;
        }
        self.session
            .send(FrameType::Reset, self.id, reason.as_bytes());
        self.gone.store(true, Ordering::SeqCst);
        self.finish(None);
    }

    fn remote_ended(&self) {
        if self.remote_done.swap(true, Ordering::SeqCst) {
            return;
        }
        self.settle();
    }

    fn remote_reset(&self, reason: String) {
        if self.gone.swap(true, Ordering::SeqCst) {
            return;
        }
        self.finish(Some(GatewayException::new("reset", reason)));
    }

    fn broke(&self, error: GatewayException, quietly: bool) {
        if self.gone.swap(true, Ordering::SeqCst) {
            return;
        }
        self.finish(if quietly { None } else { Some(error) });
    }

    fn settle(&self) {
        if self.local_done.load(Ordering::SeqCst)
            && self.remote_done.load(Ordering::SeqCst)
            && !self.gone.swap(true, Ordering::SeqCst)
        {
            self.finish(None);
        }
    }

    fn finish(&self, error: Option<GatewayException>) {
        self.session.inner.streams.lock().unwrap().remove(&self.id);
        if let Some(tx) = self.waiting.lock().unwrap().take() {
            let _ = tx.send(());
        }
        let this = self as *const GatewayStream;
        let _ = this;
        // Signal `done` waiters.
        let ended = self.ended.clone();
        tokio::spawn(async move {
            if let Some(tx) = ended.lock().await.take() {
                let _ = tx.send(error.map(Err).unwrap_or(Ok(())));
            }
        });
    }
}

/// What a computer is: who it is, where it was last seen, and its optional relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayTarget {
    pub key: String,
    pub addresses: Vec<String>,
    pub relay: Option<String>,
    pub relay_token: Option<String>,
}

/// Detailed result of [`GatewayDialer::dial_with_info`].
#[derive(Clone)]
pub struct GatewayDialOutcome {
    pub session: Arc<GatewaySession>,
    pub path: GatewayPath,
    pub address: Option<String>,
    pub relay_ice_servers: Vec<RemoteIceServer>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GatewayPath {
    Lan,
    Relay,
    P2p,
}

impl GatewayPath {
    pub fn wire(&self) -> &'static str {
        match self {
            GatewayPath::Lan => "lan",
            GatewayPath::Relay => "relay",
            GatewayPath::P2p => "p2p",
        }
    }
}

pub fn parse_gateway_address(address: &str) -> Option<(String, u16)> {
    let (host, port) = address.rsplit_once(':')?;
    Some((host.to_string(), port.parse().ok()?))
}

pub fn gateway_key_hash(public_key: &str) -> String {
    use sha2::{Digest, Sha256};
    let raw = crate::crypto::from_base64url(public_key).unwrap_or_default();
    let digest = Sha256::digest(&raw);
    digest[..8].iter().map(|b| format!("{b:02x}")).collect()
}

pub fn gateway_find_request(public_key: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({"dshgo": 1, "find": gateway_key_hash(public_key)})).unwrap()
}

/// Opens the byte stream to one address; tests give it a stand-in.
pub type GatewayConnector = Arc<
    dyn Fn(&str, u16, Duration) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = GatewayResult<Arc<dyn GatewayByteChannel>>> + Send>,
        > + Send
        + Sync,
>;

/// Looks for a computer by its key on the local network and gives the
/// addresses that answered.
pub type GatewayFinder = Arc<
    dyn Fn(&str) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<String>> + Send>> + Send + Sync,
>;

/// Opens a byte stream to a host through a gateway relay.
pub type GatewayRelayConnector = Arc<
    dyn Fn(&str, &str, Option<&str>, Duration) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = GatewayResult<Arc<dyn GatewayByteChannel>>> + Send>,
        > + Send
        + Sync,
>;

const HOST_DEFINITIVE: [&str; 3] = ["unknown", "expired", "version"];
const RELAY_PRIORITY: [&str; 2] = ["relay-auth", "busy"];

pub struct GatewayDialer {
    pub identity: GatewayIdentity,
    pub name: String,
    pub platform: String,
    connector: GatewayConnector,
    finder: GatewayFinder,
    relay_connector: GatewayRelayConnector,
    pub connect_timeout: Duration,
    pub relay_timeout: Duration,
    pub lan_head_start: Duration,
    pub timings: GatewayTimings,
    pub peer_connector: Option<crate::webrtc_transport::PeerConnector>,
}

impl GatewayDialer {
    pub fn new(
        identity: GatewayIdentity,
        name: String,
        platform: String,
        connect_timeout: Duration,
        relay_timeout: Duration,
        lan_head_start: Duration,
        timings: GatewayTimings,
    ) -> Self {
        GatewayDialer {
            identity,
            name,
            platform,
            connector: Arc::new(|host, port, timeout| {
                let host = host.to_string();
                Box::pin(async move {
                    let channel: Arc<dyn GatewayByteChannel> =
                        SocketGatewayChannel::connect(&host, port, timeout).await?;
                    Ok(channel)
                })
            }),
            finder: Arc::new(|_key| Box::pin(async { Vec::new() })),
            relay_connector: Arc::new(|relay_url, host_key, auth, timeout| {
                let relay_url = relay_url.to_string();
                let host_key = host_key.to_string();
                let auth = auth.map(str::to_string);
                Box::pin(async move {
                    crate::gateway_relay::connect_relay_gateway_channel(
                        &relay_url,
                        &host_key,
                        auth.as_deref(),
                        timeout,
                    )
                    .await
                    .map(|c| c as Arc<dyn GatewayByteChannel>)
                })
            }),
            connect_timeout,
            relay_timeout,
            lan_head_start,
            timings,
            peer_connector: None,
        }
    }

    /// A session with `target`. An answer from the computer itself
    /// (unknown, expired, a different key) ends it; an unreachable address
    /// goes on to the next.
    pub async fn dial(
        &self,
        target: &GatewayTarget,
        pair: Option<&str>,
    ) -> GatewayResult<GatewayDialOutcome> {
        let relay = target.relay.as_deref().map(str::trim).filter(|r| !r.is_empty());
        if relay.is_none() {
            let Some(win) = self.dial_lan(target, pair, false).await? else {
                return Err(GatewayException::new("unreachable", "no address answered"));
            };
            return Ok(GatewayDialOutcome {
                session: win.session,
                path: GatewayPath::Lan,
                address: win.address,
                relay_ice_servers: Vec::new(),
            });
        }
        let relay = relay.unwrap();
        if target.addresses.is_empty() {
            let session = self.dial_relay_only(target, relay, pair).await?;
            return Ok(GatewayDialOutcome {
                session,
                path: GatewayPath::Relay,
                address: None,
                relay_ice_servers: Vec::new(),
            });
        }
        // One-time pairing secret: never race LAN and Relay simultaneously
        // or one path could consume the secret and break the other. Try LAN
        // sequentially first.
        if pair.is_some() {
            match self.dial_lan(target, pair, false).await {
                Ok(Some(win)) => {
                    return Ok(GatewayDialOutcome {
                        session: win.session,
                        path: GatewayPath::Lan,
                        address: win.address,
                        relay_ice_servers: Vec::new(),
                    });
                }
                Ok(None) => {}
                Err(error) if HOST_DEFINITIVE.contains(&error.code.as_str()) => return Err(error),
                Err(_) => {}
            }
            let session = self.dial_relay_only(target, relay, pair).await?;
            return Ok(GatewayDialOutcome {
                session,
                path: GatewayPath::Relay,
                address: None,
                relay_ice_servers: Vec::new(),
            });
        }
        self.dial_lan_then_race_relay(target, relay).await
    }

    async fn dial_lan(
        &self,
        target: &GatewayTarget,
        pair: Option<&str>,
        _is_cancelled: bool,
    ) -> GatewayResult<Option<DialWin>> {
        let mut tried: HashSet<String> = HashSet::new();
        let mut last: Option<GatewayException> = None;
        for address in &target.addresses {
            if let Some(win) = self.through(address, target, pair, &mut tried).await {
                return Ok(Some(win));
            }
            if let Err(error) = self
                .through_result(address, target, pair, &mut tried)
                .await
            {
                if HOST_DEFINITIVE.contains(&error.code.as_str()) {
                    return Err(error);
                }
                last = Some(error);
            }
        }
        if pair.is_none() {
            for address in (self.finder)(&target.key).await {
                if let Some(win) = self.through(&address, target, pair, &mut tried).await {
                    return Ok(Some(win));
                }
            }
        }
        Err(GatewayException::new(
            "unreachable",
            last.map(|e| e.message).unwrap_or_else(|| "no address answered".into()),
        ))
    }

    async fn through(
        &self,
        address: &str,
        target: &GatewayTarget,
        pair: Option<&str>,
        tried: &mut HashSet<String>,
    ) -> Option<DialWin> {
        self.through_result(address, target, pair, tried)
            .await
            .ok()
            .flatten()
    }

    async fn through_result(
        &self,
        address: &str,
        target: &GatewayTarget,
        pair: Option<&str>,
        tried: &mut HashSet<String>,
    ) -> GatewayResult<Option<DialWin>> {
        if !tried.insert(address.to_string()) {
            return Ok(None);
        }
        let Some((host, port)) = parse_gateway_address(address) else {
            return Ok(None);
        };
        let channel = (self.connector)(&host, port, self.connect_timeout).await?;
        let session = GatewaySession::connect(
            channel,
            &self.identity,
            &target.key,
            &self.name,
            &self.platform,
            pair,
            &[],
            self.timings,
            None,
        )
        .await?;
        Ok(Some(DialWin {
            session,
            path: GatewayPath::Lan,
            address: Some(address.to_string()),
        }))
    }

    async fn dial_relay_only(
        &self,
        target: &GatewayTarget,
        relay_url: &str,
        pair: Option<&str>,
    ) -> GatewayResult<Arc<GatewaySession>> {
        match self.dial_relay(target, relay_url, pair).await {
            Ok(Some(session)) => Ok(session),
            Ok(None) => Err(GatewayException::new("unreachable", "relay did not answer")),
            Err(error) => {
                if HOST_DEFINITIVE.contains(&error.code.as_str())
                    || RELAY_PRIORITY.contains(&error.code.as_str())
                {
                    Err(error)
                } else {
                    Err(GatewayException::new(
                        "unreachable",
                        if error.message.is_empty() {
                            error.code
                        } else {
                            error.message
                        },
                    ))
                }
            }
        }
    }

    async fn dial_relay(
        &self,
        target: &GatewayTarget,
        relay_url: &str,
        pair: Option<&str>,
    ) -> GatewayResult<Option<Arc<GatewaySession>>> {
        let channel = (self.relay_connector)(
            relay_url,
            &target.key,
            target.relay_token.as_deref(),
            self.relay_timeout,
        )
        .await?;
        let session = GatewaySession::connect(
            channel,
            &self.identity,
            &target.key,
            &self.name,
            &self.platform,
            pair,
            &[],
            self.timings,
            None,
        )
        .await?;
        Ok(Some(session))
    }

    async fn dial_lan_then_race_relay(
        &self,
        target: &GatewayTarget,
        relay_url: &str,
    ) -> GatewayResult<GatewayDialOutcome> {
        // LAN gets a head start; Relay starts after `lan_head_start` or when
        // LAN is done. Whichever establishes first wins; a definitive host
        // refusal from either side ends the dial.
        let lan = self.clone_for_race();
        let relay_dialer = self.clone_for_race();
        let target_lan = target.clone();
        let target_relay = target.clone();
        let relay_url_owned = relay_url.to_string();
        let lan_head_start = self.lan_head_start;
        let lan_fut = tokio::spawn(async move {
            lan.dial_lan(&target_lan, None, false).await
        });
        let relay_fut = tokio::spawn(async move {
            tokio::time::sleep(lan_head_start).await;
            relay_dialer.dial_relay(&target_relay, &relay_url_owned, None).await
        });
        // Await both; LAN wins ties.
        let (lan_result, relay_result) = tokio::join!(lan_fut, relay_fut);
        match lan_result {
            Ok(Ok(Some(win))) => Ok(GatewayDialOutcome {
                session: win.session,
                path: GatewayPath::Lan,
                address: win.address,
                relay_ice_servers: Vec::new(),
            }),
            Ok(Err(error)) if HOST_DEFINITIVE.contains(&error.code.as_str()) => Err(error),
            _ => match relay_result {
                Ok(Ok(Some(session))) => Ok(GatewayDialOutcome {
                    session,
                    path: GatewayPath::Relay,
                    address: None,
                    relay_ice_servers: Vec::new(),
                }),
                Ok(Err(error)) => Err(error),
                _ => Err(GatewayException::new("unreachable", "no address answered")),
            },
        }
    }

    /// Attempts an in-band WebRTC P2P upgrade for an active relay
    /// `relay_session`. Returns `None` when the peer connector is unset, the
    /// host does not advertise `p2p`, `relay_session` is not on the relay
    /// path, or negotiation fails/times out.
    pub async fn try_upgrade_to_p2p(
        &self,
        relay_session: &Arc<GatewaySession>,
        host_key: &str,
        ice_servers: &[crate::peer_connection::RemoteIceServer],
        timeout: Duration,
    ) -> Option<Arc<GatewaySession>> {
        let connector = self.peer_connector.clone()?;
        if relay_session.is_closed() || !relay_session.host.supports_p2p() {
            return None;
        }
        let mut combined: Vec<crate::peer_connection::RemoteIceServer> =
            ice_servers.to_vec();
        combined.extend(relay_session.host.ice_servers.iter().cloned());
        crate::p2p_upgrade::upgrade_gateway_to_p2p(
            relay_session,
            &self.identity,
            host_key,
            &self.name,
            &self.platform,
            &connector,
            &combined,
            self.timings,
            timeout,
        )
        .await
    }

    fn clone_for_race(&self) -> Arc<GatewayDialer> {
        Arc::new(GatewayDialer {
            identity: self.identity.clone(),
            name: self.name.clone(),
            platform: self.platform.clone(),
            connector: self.connector.clone(),
            finder: self.finder.clone(),
            relay_connector: self.relay_connector.clone(),
            connect_timeout: self.connect_timeout,
            relay_timeout: self.relay_timeout,
            lan_head_start: self.lan_head_start,
            timings: self.timings,
            peer_connector: self.peer_connector.clone(),
        })
    }
}

struct DialWin {
    session: Arc<GatewaySession>,
    #[allow(dead_code)]
    path: GatewayPath,
    address: Option<String>,
}
