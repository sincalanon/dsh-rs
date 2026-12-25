//! Encrypted in-band WebRTC P2P upgrade (`relay → p2p`) for `dsh-go-gateway/1`:
//! negotiates offer/answer/trickle-ICE over a `p2p` stream inside an active
//! relay [`GatewaySession`], wraps the resulting ordered `dsh-gw`
//! DataChannel with `RTCH` 8 KiB chunking, and runs a full Noise IK
//! [`GatewaySession::connect`] over it.
//!
//! Ported from `packages/dsh_remote`'s `gateway/p2p_upgrade.dart`.

use crate::gateway::{GatewayByteChannel, GatewayIdentity, GatewaySession, GatewayTimings};
use crate::peer_connection::RemoteIceServer;
use crate::peer_connection::{
    RemoteIceTransportPolicy, RemotePeerConnection,
};
use crate::rtc_chunking::{RtcChunkCodec, RtcChunkError};
use crate::webrtc_transport::{PeerConnector, PeerHandlers};
use serde_json::{json, Map, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;

/// Ordered binary DataChannel label used by `dsh-go-gateway/1` over WebRTC.
pub const GATEWAY_DATA_CHANNEL_LABEL: &str = "dsh-gw";

/// Fallback STUN servers used when neither the relay nor the host advertises
/// ICE servers.
pub fn default_gateway_stun_servers() -> Vec<RemoteIceServer> {
    vec![
        RemoteIceServer {
            urls: vec!["stun:stun.cloudflare.com:3478".into()],
            username: None,
            credential: None,
        },
        RemoteIceServer {
            urls: vec!["stun:stun.l.google.com:19302".into()],
            username: None,
            credential: None,
        },
    ]
}

const MAX_SIGNAL_LINE_BYTES: usize = 128 * 1024;
const MAX_ICE_CANDIDATES: usize = 64;

/// Reliable byte stream backed by an open [`RemotePeerConnection`]
/// DataChannel (`dsh-gw`), applying `RTCH` 8 KiB chunking in both directions.
pub struct WebRtcGatewayChannel {
    peer: Arc<dyn RemotePeerConnection>,
    outgoing: Mutex<RtcChunkCodec>,
    incoming: Mutex<RtcChunkCodec>,
    inbound: Mutex<Option<mpsc::UnboundedReceiver<Vec<u8>>>>,
    sender: mpsc::UnboundedSender<Vec<u8>>,
    closed: AtomicBool,
    closing: AtomicBool,
}

impl WebRtcGatewayChannel {
    pub fn new(peer: Arc<dyn RemotePeerConnection>, buffered_messages: Vec<Vec<u8>>) -> Arc<Self> {
        let (sender, inbound) = mpsc::unbounded_channel();
        let channel = Arc::new(WebRtcGatewayChannel {
            peer,
            outgoing: Mutex::new(RtcChunkCodec::new()),
            incoming: Mutex::new(RtcChunkCodec::new()),
            inbound: Mutex::new(Some(inbound)),
            sender,
            closed: AtomicBool::new(false),
            closing: AtomicBool::new(false),
        });
        for message in buffered_messages {
            channel.on_message(message);
        }
        channel
    }

    /// Feeds one binary DataChannel message from `RemotePeerHandlers::on_message`.
    pub fn on_message(&self, data: Vec<u8>) {
        if self.closed.load(Ordering::SeqCst) {
            return;
        }
        let assembled = match self.incoming.lock().unwrap().decode(&data) {
            Ok(assembled) => assembled,
            Err(error) => {
                self.fail(error);
                return;
            }
        };
        if let Some(message) = assembled {
            let _ = self.sender.send(message);
        }
    }

    /// Notifies the channel that the underlying peer or DataChannel closed.
    pub fn on_closed(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        self.closing.store(true, Ordering::SeqCst);
        self.incoming.lock().unwrap().reset();
        self.outgoing.lock().unwrap().reset();
    }

    fn fail(&self, error: RtcChunkError) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        self.closing.store(true, Ordering::SeqCst);
        self.incoming.lock().unwrap().reset();
        self.outgoing.lock().unwrap().reset();
        let peer = self.peer.clone();
        tokio::spawn(async move {
            let _ = peer.close().await;
        });
        let _ = error;
    }
}

#[async_trait::async_trait]
impl GatewayByteChannel for WebRtcGatewayChannel {
    fn input(&self) -> mpsc::UnboundedReceiver<Vec<u8>> {
        self.inbound
            .lock()
            .unwrap()
            .take()
            .expect("WebRtcGatewayChannel input already taken")
    }

    fn write(&self, bytes: &[u8]) {
        if self.closed.load(Ordering::SeqCst)
            || self.closing.load(Ordering::SeqCst)
            || bytes.is_empty()
        {
            return;
        }
        let frames = match self.outgoing.lock().unwrap().encode(bytes) {
            Ok(frames) => frames,
            Err(error) => {
                self.fail(error);
                return;
            }
        };
        for frame in frames {
            let peer = self.peer.clone();
            tokio::spawn(async move {
                let _ = peer.send(&frame).await;
            });
        }
    }

    async fn close(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        self.closing.store(true, Ordering::SeqCst);
        self.incoming.lock().unwrap().reset();
        self.outgoing.lock().unwrap().reset();
        let _ = self.peer.close().await;
    }

    fn destroy(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        self.closing.store(true, Ordering::SeqCst);
        self.incoming.lock().unwrap().reset();
        self.outgoing.lock().unwrap().reset();
        let peer = self.peer.clone();
        tokio::spawn(async move {
            let _ = peer.close().await;
        });
    }
}

fn merge_ice_servers(primary: &[RemoteIceServer], secondary: &[RemoteIceServer]) -> Vec<RemoteIceServer> {
    let mut merged: Vec<RemoteIceServer> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for server in primary.iter().chain(secondary.iter()) {
        let urls: Vec<String> = server
            .urls
            .iter()
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty())
            .collect();
        if urls.is_empty() {
            continue;
        }
        let key = format!(
            "{}\u{1}{}\u{1}{}",
            urls.join("\u{0}"),
            server.username.as_deref().unwrap_or(""),
            server.credential.as_deref().unwrap_or("")
        );
        if seen.insert(key) {
            merged.push(RemoteIceServer {
                urls,
                username: server.username.clone(),
                credential: server.credential.clone(),
            });
        }
    }
    if merged.is_empty() {
        default_gateway_stun_servers()
    } else {
        merged
    }
}

/// Attempts an encrypted in-band WebRTC P2P upgrade over an active
/// `relay_session`.
///
/// Opens a `p2p` stream on `relay_session`, exchanges newline-delimited JSON
/// signaling (`offer` / `answer` / trickle `ice`), wraps the opened
/// `dsh-gw` DataChannel in a [`WebRtcGatewayChannel`], and completes a fresh
/// Noise IK [`GatewaySession::connect`].
///
/// Returns `None` on any guard miss, negotiation error, remote abort, or
/// timeout — never throws and never closes or disturbs `relay_session`.
#[allow(clippy::too_many_arguments)]
pub async fn upgrade_gateway_to_p2p(
    relay_session: &Arc<GatewaySession>,
    identity: &GatewayIdentity,
    host_key: &str,
    name: &str,
    platform: &str,
    peer_connector: &PeerConnector,
    ice_servers: &[RemoteIceServer],
    timings: GatewayTimings,
    timeout: Duration,
) -> Option<Arc<GatewaySession>> {
    if relay_session.is_closed() || !relay_session.host.supports_p2p() {
        return None;
    }
    let servers = merge_ice_servers(ice_servers, &relay_session.host.ice_servers);
    let Ok(signal) = relay_session.open("p2p") else {
        return None;
    };
    let deadline = std::time::Instant::now() + timeout;
    let remaining = |deadline: std::time::Instant| -> Duration {
        deadline.saturating_duration_since(std::time::Instant::now())
    };

    let state = Arc::new(UpgradeState {
        settled: AtomicBool::new(false),
        aborted: AtomicBool::new(false),
        remote_aborted: AtomicBool::new(false),
        offer_sent: AtomicBool::new(false),
        answered: AtomicBool::new(false),
        answering: AtomicBool::new(false),
        local_ice_count: Mutex::new(0),
        remote_ice_count: Mutex::new(0),
        early_local_ice: Mutex::new(Vec::new()),
        buffered_remote_ice: Mutex::new(Vec::new()),
        buffered_messages: Mutex::new(Vec::new()),
        line_buffer: Mutex::new(Vec::new()),
        line_bytes: Mutex::new(0),
        opened: tokio::sync::Mutex::new(None),
        active_channel: Mutex::new(None),
        closed_after_open_reason: Mutex::new(None),
        peer: Mutex::new(None),
    });

    let signal_stream = signal.clone();
    let state_stream = state.clone();
    let stream_task = tokio::spawn(async move {
        let Some(mut data) = signal_stream.take_data() else {
            return;
        };
        while let Some(chunk) = data.recv().await {
            if state_stream.settled.load(Ordering::SeqCst) {
                return;
            }
            on_signal_chunk(&state_stream, &chunk);
        }
        if !state_stream.opened() && !state_stream.answered.load(Ordering::SeqCst) {
            state_stream.fail_opening("signal-closed");
        }
    });

    let state_ice = state.clone();
    let state_open = state.clone();
    let state_msg = state.clone();
    let state_closed = state.clone();
    let signal_ice = signal.clone();
    let handlers = PeerHandlers {
        on_ice_candidate: Arc::new(move |candidate| {
            let state = state_ice.clone();
            let signal = signal_ice.clone();
            tokio::spawn(async move {
                if state.settled.load(Ordering::SeqCst)
                    || *state.local_ice_count.lock().unwrap() >= MAX_ICE_CANDIDATES
                {
                    return;
                }
                *state.local_ice_count.lock().unwrap() += 1;
                if !state.offer_sent.load(Ordering::SeqCst) {
                    state.early_local_ice.lock().unwrap().push(candidate);
                } else {
                    std::mem::drop(signal.write(
                        serde_json::to_vec(&json!({"type": "ice", "candidate": candidate}))
                            .unwrap()
                            .as_slice(),
                    ));
                }
            });
        }),
        on_open: Arc::new(move || {
            let state = state_open.clone();
            tokio::spawn(async move {
                state.complete_opening();
            });
        }),
        on_message: Arc::new(move |data| {
            let state = state_msg.clone();
            tokio::spawn(async move {
                if let Some(channel) = state.active_channel.lock().unwrap().clone() {
                    channel.on_message(data);
                } else if !state.settled.load(Ordering::SeqCst) {
                    state.buffered_messages.lock().unwrap().push(data);
                }
            });
        }),
        on_closed: Arc::new(move |reason| {
            let state = state_closed.clone();
            tokio::spawn(async move {
                if let Some(channel) = state.active_channel.lock().unwrap().clone() {
                    channel.on_closed();
                } else if !state.opened() {
                    state.fail_opening(&format!("peer-closed: {reason}"));
                } else {
                    let mut slot = state.closed_after_open_reason.lock().unwrap();
                    if slot.is_none() {
                        *slot = Some(reason);
                    }
                }
            });
        }),
    };

    let mut peer: Option<Arc<dyn RemotePeerConnection>> = None;
    let result = async {
        if remaining(deadline).is_zero() {
            return None;
        }
        let created = peer_connector(servers.clone(), RemoteIceTransportPolicy::All, handlers)
            .await
            .ok()?;
        peer = Some(created.clone());
        *state.peer.lock().unwrap() = Some(created.clone());
        let peer = created;
        if remaining(deadline).is_zero() {
            return None;
        }
        let offer_sdp = tokio::time::timeout(
            remaining(deadline),
            peer.create_offer(GATEWAY_DATA_CHANNEL_LABEL),
        )
        .await
        .ok()?
        .ok()?;
        state.offer_sent.store(true, Ordering::SeqCst);
        let mut offer = json!({"type": "offer", "sdp": offer_sdp});
        if !servers.is_empty() {
            offer["iceServers"] = Value::Array(
                servers.iter().map(|s| Value::Object(s.to_json())).collect(),
            );
        }
        std::mem::drop(signal.write(serde_json::to_vec(&offer).unwrap().as_slice()));
        let early = std::mem::take(&mut *state.early_local_ice.lock().unwrap());
        for candidate in early {
            std::mem::drop(signal.write(
                serde_json::to_vec(&json!({"type": "ice", "candidate": candidate}))
                    .unwrap()
                    .as_slice(),
            ));
        }
        if remaining(deadline).is_zero() {
            return None;
        }
        if !state.wait_opening(remaining(deadline)).await {
            return None;
        }
        if state
            .closed_after_open_reason
            .lock()
            .unwrap()
            .is_some()
        {
            return None;
        }
        let buffered = std::mem::take(&mut *state.buffered_messages.lock().unwrap());
        let rtc_channel = WebRtcGatewayChannel::new(peer.clone(), buffered);
        *state.active_channel.lock().unwrap() = Some(rtc_channel.clone());
        let rem = remaining(deadline);
        if rem.is_zero() {
            return None;
        }
        let handshake_budget = timings.handshake.min(rem);
        let p2p_timings = GatewayTimings {
            handshake: handshake_budget,
            ping_after: timings.ping_after,
            dead_after: timings.dead_after,
        };
        let p2p_session = tokio::time::timeout(
            rem,
            GatewaySession::connect(
                rtc_channel,
                identity,
                host_key,
                name,
                platform,
                None,
                &["p2p".to_string()],
                p2p_timings,
                None,
            ),
        )
        .await
        .ok()?
        .ok()?;
        state.settled.store(true, Ordering::SeqCst);
        signal.end();
        Some(p2p_session)
    }
    .await;

    stream_task.abort();
    if let Some(session) = result {
        return Some(session);
    }
    // Failure path: best-effort abort, never disturb the relay session.
    state.settled.store(true, Ordering::SeqCst);
    state.aborted.store(true, Ordering::SeqCst);
    let channel = state.active_channel.lock().unwrap().take();
    if let Some(channel) = channel {
        channel.destroy();
    } else if let Some(peer) = peer {
        let _ = peer.close().await;
    }
    if !state.remote_aborted.load(Ordering::SeqCst) && !relay_session.is_closed() {
        let abort_bytes = serde_json::to_vec(&json!({"type": "abort", "reason": "failed"})).unwrap();
        std::mem::drop(signal.write(&abort_bytes));
        signal.end();
    }
    None
}

struct UpgradeState {
    settled: AtomicBool,
    aborted: AtomicBool,
    remote_aborted: AtomicBool,
    offer_sent: AtomicBool,
    answered: AtomicBool,
    answering: AtomicBool,
    local_ice_count: Mutex<usize>,
    remote_ice_count: Mutex<usize>,
    early_local_ice: Mutex<Vec<Map<String, Value>>>,
    buffered_remote_ice: Mutex<Vec<Map<String, Value>>>,
    buffered_messages: Mutex<Vec<Vec<u8>>>,
    line_buffer: Mutex<Vec<u8>>,
    line_bytes: Mutex<usize>,
    opened: tokio::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    active_channel: Mutex<Option<Arc<WebRtcGatewayChannel>>>,
    closed_after_open_reason: Mutex<Option<String>>,
    peer: Mutex<Option<Arc<dyn RemotePeerConnection>>>,
}

impl UpgradeState {
    fn opened(&self) -> bool {
        self.opened
            .try_lock()
            .is_ok_and(|slot| slot.is_none())
    }

    fn complete_opening(&self) {
        if let Ok(mut slot) = self.opened.try_lock() {
            if let Some(tx) = slot.take() {
                let _ = tx.send(());
            }
        }
    }

    fn fail_opening(&self, _reason: &str) {
        // The opening future is awaited via `wait_opening`; a failure is
        // signalled by closing the channel without completing.
        self.opened.try_lock().ok();
    }

    async fn wait_opening(&self, timeout: Duration) -> bool {
        let (tx, rx) = tokio::sync::oneshot::channel();
        {
            let mut slot = self.opened.lock().await;
            if slot.is_none() {
                return true; // already completed
            }
            *slot = Some(tx);
        }
        tokio::time::timeout(timeout, rx)
            .await
            .is_ok_and(|result| result.is_ok())
    }
}

fn on_signal_chunk(state: &Arc<UpgradeState>, chunk: &[u8]) {
    if state.settled.load(Ordering::SeqCst) {
        return;
    }
    let mut start = 0;
    for (i, &byte) in chunk.iter().enumerate() {
        if byte == 0x0a {
            let segment_len = i - start;
            {
                let mut line_bytes = state.line_bytes.lock().unwrap();
                if *line_bytes + segment_len > MAX_SIGNAL_LINE_BYTES {
                    state.fail_opening("line-too-long");
                    return;
                }
                if segment_len > 0 {
                    state
                        .line_buffer
                        .lock()
                        .unwrap()
                        .extend_from_slice(&chunk[start..i]);
                }
                *line_bytes = 0;
            }
            let line = std::mem::take(&mut *state.line_buffer.lock().unwrap());
            handle_signal_line(state, &line);
            if state.settled.load(Ordering::SeqCst) {
                return;
            }
            start = i + 1;
        }
    }
    if start < chunk.len() {
        let tail_len = chunk.len() - start;
        let mut line_bytes = state.line_bytes.lock().unwrap();
        if *line_bytes + tail_len > MAX_SIGNAL_LINE_BYTES {
            state.fail_opening("line-too-long");
            return;
        }
        state
            .line_buffer
            .lock()
            .unwrap()
            .extend_from_slice(&chunk[start..]);
        *line_bytes += tail_len;
    }
}

fn handle_signal_line(state: &Arc<UpgradeState>, line_bytes: &[u8]) {
    if state.settled.load(Ordering::SeqCst) {
        return;
    }
    let mut end = line_bytes.len();
    if end > 0 && line_bytes[end - 1] == 0x0d {
        end -= 1;
    }
    if end == 0 {
        return;
    }
    let Ok(text) = std::str::from_utf8(&line_bytes[..end]) else {
        state.fail_opening("invalid-utf8");
        return;
    };
    let Ok(frame) = serde_json::from_str::<Value>(text) else {
        state.fail_opening("invalid-json");
        return;
    };
    let Some(map) = frame.as_object() else {
        state.fail_opening("invalid-json");
        return;
    };
    match map.get("type").and_then(Value::as_str) {
        Some("answer") => {
            if state.answered.load(Ordering::SeqCst) || state.answering.load(Ordering::SeqCst) {
                return;
            }
            let Some(sdp) = map.get("sdp").and_then(Value::as_str).filter(|s| !s.is_empty()) else {
                state.fail_opening("invalid-answer");
                return;
            };
            state.answering.store(true, Ordering::SeqCst);
            let Some(peer) = state.peer.lock().unwrap().clone() else {
                state.fail_opening("invalid-answer");
                return;
            };
            let sdp = sdp.to_string();
            let state = state.clone();
            tokio::spawn(async move {
                if peer.set_answer(&sdp).await.is_ok() {
                    state.answered.store(true, Ordering::SeqCst);
                    let pending = std::mem::take(&mut *state.buffered_remote_ice.lock().unwrap());
                    for candidate in pending {
                        let _ = peer.add_ice_candidate(candidate).await;
                    }
                }
            });
        }
        Some("ice") => {
            if *state.remote_ice_count.lock().unwrap() >= MAX_ICE_CANDIDATES {
                return;
            }
            let Some(candidate) = map.get("candidate").and_then(Value::as_object) else {
                return;
            };
            if !candidate.contains_key("candidate") {
                return;
            }
            *state.remote_ice_count.lock().unwrap() += 1;
            state.buffered_remote_ice.lock().unwrap().push(candidate.clone());
        }
        Some("abort") => {
            state.remote_aborted.store(true, Ordering::SeqCst);
            state.fail_opening("remote-abort");
        }
        _ => {}
    }
}
