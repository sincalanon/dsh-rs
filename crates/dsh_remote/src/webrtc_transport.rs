//! Direct data plane (LAN / P2P / TURN): the client side of upstream
//! `packages/webrtc/src/adaptive-transport.ts` (`tryWebRtc`, `negotiate`)
//! and `rtc-data-channel.ts` (initiator), over a platform
//! [`RemotePeerConnection`]. Ported from `packages/dsh_remote`'s
//! `transport/webrtc_transport.dart`.
//!
//! Order: `connect.accepted` → ICE servers → `signal.offer` →
//! `signal.answer` / `signal.ice` both ways → DataChannel open →
//! `transport.selected` (`lan` / `p2p` / `turn`) → Noise handshake on the
//! Control socket → ciphertext as binary DataChannel messages (`RTCH`
//! chunks above 8 KiB). An active DataChannel closing ends the connection;
//! a reconnect negotiates a new one with a new Noise session. Control loss
//! can recover while its authorization lease and the DataChannel remain valid.

use crate::peer_connection::{
    selected_peer_network_info, selected_peer_path, selected_peer_round_trip_time,
    stun_only_ice_servers, RemoteIceServer, RemoteIceTransportPolicy, RemotePeerConnection,
    REMOTE_DATA_CHANNEL_LABEL,
};
use crate::relay_transport::RelayTransport;
use crate::rtc_chunking::RtcChunkCodec;
use crate::transport::{
    ControlFrame, RemoteConnectionInfo, RemotePeerNetworkInfo, RemoteTransportClosed,
    RemoteTransportException, RemoteTransportMode, SecureHandshakeTransport, TransportResult,
};
use serde_json::{json, Map, Value};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// WebRTC failed before connecting the secure channel. If the DataChannel
/// opened, the Host may already have bound this tunnel to RTC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebRtcUnavailable {
    pub message: String,
    pub timed_out: bool,
    pub turn_unavailable: bool,
    pub data_channel_opened: bool,
}

impl WebRtcUnavailable {
    pub fn new(message: impl Into<String>) -> Self {
        WebRtcUnavailable {
            message: message.into(),
            timed_out: false,
            turn_unavailable: false,
            data_channel_opened: false,
        }
    }
}

impl std::fmt::Display for WebRtcUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "WebRtcUnavailable: {}", self.message)
    }
}

impl std::error::Error for WebRtcUnavailable {}

pub type PeerConnector = Arc<
    dyn Fn(
            Vec<RemoteIceServer>,
            RemoteIceTransportPolicy,
            PeerHandlers,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<Arc<dyn RemotePeerConnection>, String>> + Send>,
        > + Send
        + Sync,
>;

pub struct PeerHandlers {
    pub on_ice_candidate: Arc<dyn Fn(Map<String, Value>) + Send + Sync>,
    pub on_open: Arc<dyn Fn() + Send + Sync>,
    pub on_message: Arc<dyn Fn(Vec<u8>) + Send + Sync>,
    pub on_closed: Arc<dyn Fn(String) + Send + Sync>,
}

type DataHandler = Arc<dyn Fn(Vec<u8>, Option<u64>) + Send + Sync>;
type HandshakeHandler = Arc<dyn Fn(u32, Vec<u8>) + Send + Sync>;
type ClosedHandler = Arc<dyn Fn(RemoteTransportClosed) + Send + Sync>;
type IceServersFn = Arc<
    dyn Fn(String) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<Vec<RemoteIceServer>, String>> + Send>,
        > + Send
        + Sync,
>;

struct TransportInner {
    peer: Option<Arc<dyn RemotePeerConnection>>,
    mode: RemoteTransportMode,
    actual_mode: Option<RemoteTransportMode>,
    round_trip_time: Option<Duration>,
    peer_network: Option<RemotePeerNetworkInfo>,
    data_channel_opened: bool,
    answered: bool,
    remote_candidates: Vec<Map<String, Value>>,
    early_candidates: Option<Vec<Map<String, Value>>>,
    closed: bool,
    closed_notified: bool,
    pending_close: Option<RemoteTransportClosed>,
    on_data: Option<DataHandler>,
    on_handshake: Option<HandshakeHandler>,
    on_closed: Option<ClosedHandler>,
    backlog: Vec<BacklogAction>,
    opening: Option<tokio::sync::oneshot::Sender<Result<(), WebRtcUnavailable>>>,
}

enum BacklogAction {
    Data(Vec<u8>),
}

pub struct WebRtcTransport {
    self_weak: std::sync::OnceLock<std::sync::Weak<Self>>,
    control: Arc<RelayTransport>,
    relay_only: bool,
    inner: Mutex<TransportInner>,
    outgoing: Mutex<RtcChunkCodec>,
    incoming: Mutex<RtcChunkCodec>,
}

impl WebRtcTransport {
    /// Negotiates a DataChannel for `control`, which must have returned
    /// from [`RelayTransport::connect`] with non-empty direct transports.
    ///
    /// `ice_servers` fetches the connection's STUN / TURN servers; when it
    /// fails or exceeds `ice_servers_timeout` (10 s by default), direct
    /// candidates are still tried. Each new attempt fetches its own
    /// credentials. TURN is dropped unless `transport.turn` was negotiated.
    /// `timeout` is the local negotiation deadline when the Server does not
    /// supply `webrtcFallbackTimeoutMs`; server budgets stay within 15 s.
    ///
    /// Throws [`WebRtcUnavailable`] when no DataChannel opened, and the
    /// [`RemoteTransportException`] of the Control socket when that one failed.
    pub async fn negotiate(
        control: Arc<RelayTransport>,
        connector: PeerConnector,
        ice_servers: IceServersFn,
        timeout: Duration,
        ice_servers_timeout: Duration,
        relay_only: bool,
    ) -> Result<Arc<Self>, Box<dyn std::error::Error + Send + Sync>> {
        let transport = Arc::new(WebRtcTransport {
            self_weak: std::sync::OnceLock::new(),
            control,
            relay_only,
            inner: Mutex::new(TransportInner {
                peer: None,
                mode: RemoteTransportMode::P2p,
                actual_mode: None,
                round_trip_time: None,
                peer_network: None,
                data_channel_opened: false,
                answered: false,
                remote_candidates: Vec::new(),
                early_candidates: Some(Vec::new()),
                closed: false,
                closed_notified: false,
                pending_close: None,
                on_data: None,
                on_handshake: None,
                on_closed: None,
                backlog: Vec::new(),
                opening: None,
            }),
            outgoing: Mutex::new(RtcChunkCodec::new()),
            incoming: Mutex::new(RtcChunkCodec::new()),
        });
        let _ = transport.self_weak.set(Arc::downgrade(&transport));
        match transport
            .negotiate_inner(connector, ice_servers, timeout, ice_servers_timeout)
            .await
        {
            Ok(()) => Ok(transport),
            Err(error) => {
                transport.control.check_control_health();
                let close_control = matches!(error, NegotiateError::Transport(_))
                    || transport.inner.lock().unwrap().pending_close.is_some();
                transport.abort(close_control).await;
                if transport.inner.lock().unwrap().pending_close.is_some() {
                    let _ = transport.check();
                }
                match error {
                    NegotiateError::Transport(e) => Err(Box::new(e)),
                    NegotiateError::Unavailable(mut e) => {
                        if transport.inner.lock().unwrap().data_channel_opened {
                            e.data_channel_opened = true;
                        }
                        Err(Box::new(e))
                    }
                }
            }
        }
    }

    pub fn actual_mode(&self) -> Option<RemoteTransportMode> {
        self.inner.lock().unwrap().actual_mode
    }

    pub fn round_trip_time(&self) -> Option<Duration> {
        self.inner.lock().unwrap().round_trip_time
    }

    pub fn peer_network(&self) -> Option<RemotePeerNetworkInfo> {
        self.inner.lock().unwrap().peer_network.clone()
    }

    /// Reads native stats only; no network probe, and a stalled platform
    /// call cannot hold up the caller. Stats after close are never consulted.
    pub async fn inspect_network(&self) {
        let Some(peer) = self.inner.lock().unwrap().peer.clone() else {
            return;
        };
        if self.inner.lock().unwrap().closed {
            return;
        }
        match tokio::time::timeout(Duration::from_millis(250), peer.stats()).await {
            Ok(Ok(stats)) => {
                if self.inner.lock().unwrap().closed {
                    return;
                }
                let mut inner = self.inner.lock().unwrap();
                inner.actual_mode = selected_peer_path(&stats);
                inner.round_trip_time = selected_peer_round_trip_time(&stats);
                inner.peer_network = selected_peer_network_info(&stats);
            }
            _ => {
                let mut inner = self.inner.lock().unwrap();
                inner.actual_mode = None;
                inner.round_trip_time = None;
                inner.peer_network = None;
            }
        }
    }

    async fn negotiate_inner(
        &self,
        connector: PeerConnector,
        fetch_ice_servers: IceServersFn,
        local_timeout: Duration,
        ice_servers_timeout: Duration,
    ) -> Result<(), NegotiateError> {
        let (opening_tx, opening_rx) = tokio::sync::oneshot::channel();
        self.inner.lock().unwrap().opening = Some(opening_tx);
        // Register control handlers: signal frames drive negotiation,
        // handshake frames pass through, relay data is ignored (the Host
        // bound to WebRTC sends nothing on the Relay).
        let this_signal = self.upgrade();
        self.control.set_on_signal(Some(Arc::new(move |frame| {
            let this = this_signal.clone();
            tokio::spawn(async move {
                this.on_signal(frame).await;
            });
        })));
        let control = self.control.clone();
        let this_handshake = self.upgrade();
        let this_closed = self.upgrade();
        control.listen(
            Arc::new(|_, _| {}),
            Arc::new(move |step, data| {
                let this = this_handshake.clone();
                tokio::spawn(async move {
                    this.deliver_handshake(step, data);
                });
            }),
            Arc::new(move |reason| {
                let this = this_closed.clone();
                tokio::spawn(async move {
                    this.on_control_closed(reason).await;
                });
            }),
        );
        let connection_id = self
            .control
            .connection_info()
            .map(|info| info.connection_id)
            .unwrap_or_default();
        let servers = match tokio::time::timeout(
            ice_servers_timeout,
            fetch_ice_servers(connection_id),
        )
        .await
        {
            Ok(Ok(servers)) => servers,
            _ => Vec::new(), // No STUN / TURN: host candidates can still reach a Host on the LAN.
        };
        self.check()?;
        // The first attempt must give direct ICE its own window. Even a
        // remote relay candidate could otherwise make TURN win before P2P
        // was tried.
        let servers = if !self.relay_only {
            stun_only_ice_servers(&servers)
        } else {
            servers
        };
        if self.relay_only
            && (!self.control.direct_transports().contains(&"turn".to_string())
                || !servers.iter().any(|s| {
                    s.urls
                        .iter()
                        .any(|u| u.trim().to_ascii_lowercase().starts_with("turn"))
                }))
        {
            return Err(NegotiateError::Unavailable(WebRtcUnavailable {
                message: "No negotiated TURN server is available.".into(),
                timed_out: false,
                turn_unavailable: true,
                data_channel_opened: false,
            }));
        }
        let timeout = local_timeout.min(Duration::from_secs(15));
        let peer = match tokio::time::timeout(
            timeout,
            self.open_peer(connector, servers, opening_rx),
        )
        .await
        {
            Ok(Ok(peer)) => peer,
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                self.check()?;
                return Err(NegotiateError::Unavailable(WebRtcUnavailable {
                    message: format!("No DataChannel within {} ms.", timeout.as_millis()),
                    timed_out: true,
                    turn_unavailable: false,
                    data_channel_opened: false,
                }));
            }
        };
        self.check()?;
        let path = self.selected_path(&peer).await;
        self.check()?;
        self.inner.lock().unwrap().actual_mode = path;
        if !self.relay_only && path == Some(RemoteTransportMode::Turn) {
            return Err(NegotiateError::Unavailable(WebRtcUnavailable::new(
                "TURN was selected during a direct-only attempt.",
            )));
        }
        if self.relay_only && !matches!(path, None | Some(RemoteTransportMode::Turn)) {
            return Err(NegotiateError::Unavailable(WebRtcUnavailable::new(
                "A non-relay pair was selected during the TURN attempt.",
            )));
        }
        let direct = self.control.direct_transports();
        // A Host on an older Server that only knows p2p still gets a LAN path.
        let selected = path.unwrap_or(if self.relay_only {
            RemoteTransportMode::Turn
        } else {
            RemoteTransportMode::P2p
        });
        let wire = if selected == RemoteTransportMode::Lan && !direct.contains(&"lan".to_string()) {
            RemoteTransportMode::P2p
        } else {
            selected
        };
        if !direct.contains(&wire.wire().to_string()) {
            return Err(NegotiateError::Unavailable(WebRtcUnavailable::new(format!(
                "WebRTC selected unnegotiated transport {}.",
                wire.wire()
            ))));
        }
        self.inner.lock().unwrap().mode = wire;
        // Before the handshake: the Host binds the Noise channel to the
        // data plane this names.
        let _ = self.control.send_signal(
            "transport.selected",
            json!({"transport": wire.wire()}).as_object().unwrap().clone(),
        );
        let this = self.upgrade();
        self.control.confirm_webrtc_data_plane(Arc::new(move || {
            let inner = this.inner.lock().unwrap();
            !inner.closed && inner.peer.is_some()
        }));
        self.inner.lock().unwrap().opening = None;
        Ok(())
    }

    async fn open_peer(
        &self,
        connector: PeerConnector,
        servers: Vec<RemoteIceServer>,
        opening_rx: tokio::sync::oneshot::Receiver<Result<(), WebRtcUnavailable>>,
    ) -> Result<Arc<dyn RemotePeerConnection>, NegotiateError> {
        let this_ice = self.upgrade();
        let this_open = self.upgrade();
        let this_msg = self.upgrade();
        let this_closed = self.upgrade();
        let policy = if self.relay_only {
            RemoteIceTransportPolicy::Relay
        } else {
            RemoteIceTransportPolicy::All
        };
        let handlers = PeerHandlers {
            on_ice_candidate: Arc::new(move |candidate| {
                let this = this_ice.clone();
                tokio::spawn(async move {
                    this.on_ice_candidate(candidate).await;
                });
            }),
            on_open: Arc::new(move || {
                let this = this_open.clone();
                tokio::spawn(async move {
                    this.on_open();
                });
            }),
            on_message: Arc::new(move |data| {
                let this = this_msg.clone();
                tokio::spawn(async move {
                    this.receive(data).await;
                });
            }),
            on_closed: Arc::new(move |reason| {
                let this = this_closed.clone();
                tokio::spawn(async move {
                    this.on_peer_closed(reason).await;
                });
            }),
        };
        let peer = connector(servers, policy, handlers)
            .await
            .map_err(|e| NegotiateError::Unavailable(WebRtcUnavailable::new(e)))?;
        if self.inner.lock().unwrap().closed {
            let _ = peer.close().await;
            self.check()?;
        }
        self.inner.lock().unwrap().peer = Some(peer.clone());
        self.check()?;
        let offer = peer
            .create_offer(REMOTE_DATA_CHANNEL_LABEL)
            .await
            .map_err(|e| NegotiateError::Unavailable(WebRtcUnavailable::new(e)))?;
        self.check()?;
        let offer_wire = if self.relay_only {
            offer
        } else {
            without_relay_candidates(&offer)
        };
        let _ = self.control.send_signal(
            "signal.offer",
            json!({"sdp": offer_wire}).as_object().unwrap().clone(),
        );
        let early = self.inner.lock().unwrap().early_candidates.take().unwrap_or_default();
        for candidate in early {
            let _ = self.control.send_signal(
                "signal.ice",
                json!({"candidate": candidate}).as_object().unwrap().clone(),
            );
        }
        match opening_rx.await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return Err(NegotiateError::Unavailable(e)),
            Err(_) => {
                return Err(NegotiateError::Unavailable(WebRtcUnavailable::new(
                    "No DataChannel within the deadline.",
                )));
            }
        }
        Ok(peer)
    }

    fn on_open(&self) {
        let mut inner = self.inner.lock().unwrap();
        inner.data_channel_opened = true;
        if let Some(tx) = inner.opening.take() {
            let _ = tx.send(Ok(()));
        }
    }

    async fn on_ice_candidate(&self, candidate: Map<String, Value>) {
        let mut inner = self.inner.lock().unwrap();
        if inner.closed {
            return;
        }
        if !self.relay_only && is_relay_candidate(&candidate) {
            return;
        }
        if let Some(early) = inner.early_candidates.as_mut() {
            early.push(candidate);
            return;
        }
        drop(inner);
        self.signal("signal.ice", json!({"candidate": candidate}).as_object().unwrap().clone());
    }

    fn signal(&self, type_: &str, payload: Map<String, Value>) {
        let inner = self.inner.lock().unwrap();
        if inner.closed || inner.pending_close.is_some() || inner.opening.is_none() {
            return;
        }
        drop(inner);
        if let Err(error) = self.control.send_signal(type_, payload) {
            let this = self.upgrade();
            tokio::spawn(async move {
                this.on_control_closed(RemoteTransportClosed {
                    code: error.code,
                    message: error.message,
                    retryable: error.retryable,
                    close_code: error.close_code,
                })
                .await;
            });
        }
    }

    fn check(&self) -> Result<(), NegotiateError> {
        self.control.check_control_health();
        if let Some(reason) = self.inner.lock().unwrap().pending_close.clone() {
            return Err(NegotiateError::Transport(RemoteTransportException {
                code: reason.code,
                message: reason.message,
                retryable: reason.retryable,
                close_code: reason.close_code,
            }));
        }
        if self.inner.lock().unwrap().closed {
            return Err(NegotiateError::Unavailable(WebRtcUnavailable::new(
                "The direct connection closed during negotiation.",
            )));
        }
        Ok(())
    }

    async fn selected_path(&self, peer: &Arc<dyn RemotePeerConnection>) -> Option<RemoteTransportMode> {
        let mut path = None;
        for attempt in 0..6 {
            if attempt > 0 {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            if self.check().is_err() {
                break;
            }
            if let Ok(Ok(stats)) = tokio::time::timeout(Duration::from_millis(250), peer.stats()).await {
                if self.inner.lock().unwrap().closed
                    || self.inner.lock().unwrap().pending_close.is_some()
                {
                    break;
                }
                path = selected_peer_path(&stats).or(path);
                let mut inner = self.inner.lock().unwrap();
                inner.round_trip_time = selected_peer_round_trip_time(&stats);
                inner.peer_network = selected_peer_network_info(&stats);
            }
            if path.is_some() && path != Some(RemoteTransportMode::P2p) {
                break;
            }
        }
        path
    }

    async fn on_signal(&self, frame: ControlFrame) {
        let Some(peer) = self.inner.lock().unwrap().peer.clone() else {
            return;
        };
        if self.inner.lock().unwrap().closed {
            return;
        }
        match frame.type_.as_str() {
            "signal.answer" => {
                if self.inner.lock().unwrap().answered {
                    return;
                }
                self.inner.lock().unwrap().answered = true;
                let Some(answer) = frame.payload.get("sdp").and_then(Value::as_str) else {
                    return;
                };
                let answer = if self.relay_only {
                    answer.to_string()
                } else {
                    without_relay_candidates(answer)
                };
                self.apply_answer(peer, answer).await;
            }
            "signal.ice" => {
                let Some(candidate) = frame
                    .payload
                    .get("candidate")
                    .and_then(Value::as_object)
                    .cloned()
                else {
                    return;
                };
                if !self.relay_only && is_relay_candidate(&candidate) {
                    return;
                }
                if self.inner.lock().unwrap().answered {
                    let _ = peer.add_ice_candidate(candidate).await;
                } else {
                    self.inner.lock().unwrap().remote_candidates.push(candidate);
                }
            }
            _ => {
                // The Host's own transport.selected confirms what we chose.
            }
        }
    }

    async fn apply_answer(&self, peer: Arc<dyn RemotePeerConnection>, sdp: String) {
        if let Err(error) = peer.set_answer(&sdp).await {
            if self.inner.lock().unwrap().closed {
                return;
            }
            if let Some(tx) = self.inner.lock().unwrap().opening.take() {
                let _ = tx.send(Err(WebRtcUnavailable::new(format!(
                    "Invalid answer: {error}"
                ))));
            }
            return;
        }
        if self.inner.lock().unwrap().closed {
            return;
        }
        let buffered = std::mem::take(&mut self.inner.lock().unwrap().remote_candidates);
        for candidate in buffered {
            if self.inner.lock().unwrap().closed {
                return;
            }
            let _ = peer.add_ice_candidate(candidate).await;
        }
    }

    async fn on_peer_closed(&self, reason: String) {
        if self.inner.lock().unwrap().closed {
            return;
        }
        if self.inner.lock().unwrap().opening.is_some() {
            if let Some(tx) = self.inner.lock().unwrap().opening.take() {
                let _ = tx.send(Err(WebRtcUnavailable::new(reason)));
            }
            self.abort(false).await;
        } else {
            self.fail(RemoteTransportClosed::new(
                "CONNECTION_FAILED",
                format!("The direct connection closed: {reason}"),
            ));
        }
    }

    async fn on_control_closed(&self, reason: RemoteTransportClosed) {
        if self.inner.lock().unwrap().opening.is_some() {
            self.inner.lock().unwrap().pending_close = Some(reason.clone());
            if let Some(tx) = self.inner.lock().unwrap().opening.take() {
                let _ = tx.send(Err(WebRtcUnavailable::new(reason.message)));
            }
            return;
        }
        self.fail(reason);
    }

    async fn receive(&self, frame: Vec<u8>) {
        if self.inner.lock().unwrap().closed {
            return;
        }
        self.control.check_control_health();
        if self.inner.lock().unwrap().closed
            || self.inner.lock().unwrap().pending_close.is_some()
        {
            return;
        }
        let message = match self.incoming.lock().unwrap().decode(&frame) {
            Ok(message) => message,
            Err(error) => {
                self.fail(RemoteTransportClosed::new(
                    "SECURE_CHANNEL_FAILED",
                    error.to_string(),
                ));
                return;
            }
        };
        if let Some(message) = message {
            self.deliver_data(message);
        }
    }

    fn deliver_data(&self, message: Vec<u8>) {
        let mut inner = self.inner.lock().unwrap();
        if inner.on_data.is_none() {
            inner.backlog.push(BacklogAction::Data(message));
            return;
        }
        if let Some(handler) = inner.on_data.clone() {
            drop(inner);
            handler(message, None);
        }
    }

    fn deliver_handshake(&self, step: u32, data: Vec<u8>) {
        if let Some(handler) = self.inner.lock().unwrap().on_handshake.clone() {
            handler(step, data);
        }
    }

    fn fail(&self, reason: RemoteTransportClosed) {
        let mut inner = self.inner.lock().unwrap();
        if inner.closed {
            return;
        }
        inner.closed = true;
        let peer = inner.peer.take();
        drop(inner);
        if let Some(peer) = peer {
            tokio::spawn(async move {
                let _ = peer.close().await;
            });
        }
        let mut inner = self.inner.lock().unwrap();
        if !inner.closed_notified {
            inner.closed_notified = true;
            if let Some(handler) = inner.on_closed.clone() {
                drop(inner);
                handler(reason);
                return;
            }
        }
        inner.pending_close = Some(reason);
    }

    async fn abort(&self, close_control: bool) {
        self.inner.lock().unwrap().closed = true;
        let peer = self.inner.lock().unwrap().peer.take();
        if let Some(peer) = peer {
            let _ = peer.close().await;
        }
        if close_control {
            self.control.close().await;
        }
    }

    fn upgrade(&self) -> Arc<Self> {
        self.self_weak
            .get()
            .and_then(std::sync::Weak::upgrade)
            .expect("WebRtcTransport used after Arc drop")
    }
}

enum NegotiateError {
    Transport(RemoteTransportException),
    Unavailable(WebRtcUnavailable),
}

impl From<RemoteTransportException> for NegotiateError {
    fn from(e: RemoteTransportException) -> Self {
        NegotiateError::Transport(e)
    }
}

fn is_relay_candidate(candidate: &Map<String, Value>) -> bool {
    let text = candidate
        .get("candidate")
        .and_then(Value::as_str)
        .unwrap_or("");
    let words: Vec<&str> = text.split_whitespace().collect();
    words
        .windows(2)
        .any(|pair| pair[0].eq_ignore_ascii_case("typ") && pair[1].eq_ignore_ascii_case("relay"))
}

fn without_relay_candidates(sdp: &str) -> String {
    sdp.lines()
        .filter(|line| {
            !line.trim_start().starts_with("a=candidate:")
                || !is_relay_candidate(&json!({"candidate": line}).as_object().unwrap().clone())
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[async_trait::async_trait]
impl SecureHandshakeTransport for WebRtcTransport {
    fn mode(&self) -> RemoteTransportMode {
        self.inner.lock().unwrap().mode
    }

    fn info(&self) -> Arc<RemoteConnectionInfo> {
        self.control.info()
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
                BacklogAction::Data(message) => {
                    if let Some(handler) = self.inner.lock().unwrap().on_data.clone() {
                        handler(message, None);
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
        self.control.send_handshake(step, data).await
    }

    async fn send(&self, ciphertext: &[u8], _counter: u64) -> TransportResult<()> {
        let Some(peer) = self.inner.lock().unwrap().peer.clone() else {
            return Err(RemoteTransportException::new(
                "CONNECTION_FAILED",
                "The direct connection is not open.",
            ));
        };
        let frames = self
            .outgoing
            .lock()
            .unwrap()
            .encode(ciphertext)
            .map_err(|e| RemoteTransportException::new("CONNECTION_FAILED", e.to_string()))?;
        for frame in frames {
            self.control.check_control_health();
            if self.inner.lock().unwrap().closed {
                return Err(RemoteTransportException::new(
                    "CONNECTION_FAILED",
                    "The direct connection is not open.",
                ));
            }
            peer.send(&frame).await.map_err(|e| {
                RemoteTransportException::new("CONNECTION_FAILED", e)
            })?;
        }
        Ok(())
    }

    async fn close(&self) {
        if self.inner.lock().unwrap().closed {
            return;
        }
        self.inner.lock().unwrap().closed = true;
        self.inner.lock().unwrap().closed_notified = true;
        let peer = self.inner.lock().unwrap().peer.take();
        if let Some(peer) = peer {
            let _ = peer.close().await;
        }
        self.control.close().await;
    }
}
