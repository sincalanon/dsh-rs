//! One WebSocket channel to the Host's agent backends, ported from
//! `packages/dsh_client`'s `AgentChannel` (the HTTP carrier path).
//!
//! Requests are `{'id', 'op', ...args}`; replies are `{'id', 'ok', 'result' |
//! 'error'}`. Unsolicited frames push `events` / `closed` / `install-progress`
//! to subscribers. The remote (`agentBackends/call` + `agentBackends/watch`)
//! variant is a separate module.

use crate::agent_backends::{
    AgentAttachment, AgentBackendsSnapshot, AgentContextUsage, AgentHostSettings,
    AgentSessionPreview, AgentSubmitReceipt, AGENT_BACKENDS_CHANNEL_PATH,
};
use dsh_core::connection::DshConnection;
use dsh_core::error::{DshError, DshResult, RemoteError};
use dsh_core::json::{as_int, as_map_or_empty, as_string};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use futures_util::{SinkExt, StreamExt};
use std::time::Duration;
use tokio::sync::{broadcast, oneshot};

pub use crate::agent_backends::{AgentChannelPush, AgentInstallProgress};

type SocketConnector = Arc<
    dyn Fn() -> std::pin::Pin<Box<dyn std::future::Future<Output = DshResult<Arc<AgentSocket>>> + Send>> + Send
        + Sync,
>;

pub struct AgentChannel {
    self_weak: std::sync::OnceLock<std::sync::Weak<Self>>,
    feeds: Arc<crate::agent_feeds::AgentFeeds>,
    connect: SocketConnector,
    socket: Mutex<Option<Arc<AgentSocket>>>,
    pending: Mutex<HashMap<i64, oneshot::Sender<DshResult<Value>>>>,
    next_id: AtomicI64,
    closed: AtomicBool,
    pushes_tx: broadcast::Sender<AgentChannelPush>,
    install_tx: broadcast::Sender<AgentInstallProgress>,
    linked: Mutex<Option<bool>>,
    link_guard: tokio::sync::Mutex<()>,
}

impl AgentChannel {
    /// Opens a channel over `connect` (a WebSocket factory).
    pub fn new(connect: SocketConnector) -> Arc<Self> {
        let (pushes_tx, _) = broadcast::channel(64);
        let (install_tx, _) = broadcast::channel(64);
        let feeds_push = pushes_tx.clone();
        let channel = Arc::new(AgentChannel {
            self_weak: std::sync::OnceLock::new(),
            feeds: crate::agent_feeds::AgentFeeds::new(
                Arc::new(move |push| {
                    let _ = feeds_push.send(push);
                }),
                None,
            ),
            connect,
            socket: Mutex::new(None),
            pending: Mutex::new(HashMap::new()),
            next_id: AtomicI64::new(1),
            closed: AtomicBool::new(false),
            pushes_tx,
            install_tx,
            linked: Mutex::new(None),
            link_guard: tokio::sync::Mutex::new(()),
        });
        let _ = channel.self_weak.set(Arc::downgrade(&channel));
        channel
    }

    /// Connects through a `DshConnection`'s WebSocket.
    pub fn via_connection(connection: Arc<DshConnection>) -> Arc<Self> {
        AgentChannel::new(Arc::new(move || {
            let connection = connection.clone();
            Box::pin(async move {
                let stream = connection
                    .connect_web_socket(AGENT_BACKENDS_CHANNEL_PATH, None)
                    .await?;
                Ok(AgentSocket::from_stream(stream, connection))
            })
        }))
    }

    pub fn pushes(&self) -> broadcast::Receiver<AgentChannelPush> {
        self.pushes_tx.subscribe()
    }

    /// WS installation updates; Remote installs currently return only their final result.
    pub fn install_progress(&self) -> broadcast::Receiver<AgentInstallProgress> {
        self.install_tx.subscribe()
    }

    pub async fn request(
        &self,
        op: &str,
        args: Map<String, Value>,
        timeout: Duration,
    ) -> DshResult<Value> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(DshError::Closed("agent channel closed".into()));
        }
        let socket = self.open().await?;
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = oneshot::channel();
        self.pending.lock().unwrap().insert(id, tx);
        let mut frame = Map::new();
        frame.insert("id".into(), Value::Number(id.into()));
        frame.insert("op".into(), Value::String(op.into()));
        for (key, value) in args {
            frame.insert(key, value);
        }
        socket.send_text(serde_json::to_string(&Value::Object(frame)).unwrap());
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(DshError::Transport {
                message: "agent channel: reply dropped".into(),
                cause: None,
            }),
            Err(_) => {
                self.pending.lock().unwrap().remove(&id);
                Err(DshError::Transport {
                    message: format!("agent channel: {op} timed out"),
                    cause: None,
                })
            }
        }
    }

    async fn open(&self) -> DshResult<Arc<AgentSocket>> {
        if let Some(socket) = self.socket.lock().unwrap().clone() {
            return Ok(socket);
        }
        let socket = (self.connect)().await?;
        socket.start_reader(self.upgrade());
        *self.socket.lock().unwrap() = Some(socket.clone());
        Ok(socket)
    }

    fn upgrade(&self) -> Arc<Self> {
        self.self_weak
            .get()
            .and_then(std::sync::Weak::upgrade)
            .expect("AgentChannel used after Arc drop")
    }

    fn on_message(&self, text: &str) {
        let Ok(json) = serde_json::from_str::<Value>(text) else {
            return;
        };
        if let Some(frame) = json.as_array() {
            self.feeds.receive(frame);
            return;
        }
        let Some(message) = json.as_object() else {
            return;
        };
        if let Some(id) = as_int(message.get("id")) {
            let Some(tx) = self.pending.lock().unwrap().remove(&id) else {
                return;
            };
            if message.get("ok") == Some(&Value::Bool(true)) {
                let _ = tx.send(Ok(message.get("result").cloned().unwrap_or(Value::Null)));
            } else {
                let error = as_map_or_empty(message.get("error"));
                let _ = tx.send(Err(DshError::Remote(RemoteError {
                    code: format!(
                        "agent-backends/{}",
                        as_string(error.get("code")).unwrap_or("failed")
                    ),
                    message: as_string(error.get("message")).unwrap_or("").to_string(),
                    details: Default::default(),
                })));
            }
            return;
        }
        match as_string(message.get("op")).unwrap_or("") {
            "events" => {
                let _ = self.pushes_tx.send(AgentChannelPush::Events {
                    key: as_string(message.get("key")).unwrap_or("").to_string(),
                    events: dsh_core::json::as_list_or_empty(message.get("events"))
                        .iter()
                        .filter_map(|v| v.as_object().cloned())
                        .collect(),
                    turn: as_string(message.get("instanceId"))
                        .filter(|s| !s.is_empty())
                        .and_then(|instance_id| {
                            as_int(
                                message
                                    .get("activeTurn")
                                    .and_then(|v| v.as_object())
                                    .and_then(|m| m.get("turnToken")),
                            )
                            .map(|turn_token| crate::agent_backends::AgentTurnTarget {
                                instance_id: instance_id.to_string(),
                                turn_token,
                            })
                        }),
                    cost: None,
                });
            }
            "closed" => {
                let _ = self.pushes_tx.send(AgentChannelPush::Closed {
                    key: as_string(message.get("key")).unwrap_or("").to_string(),
                    reason: as_string(message.get("reason")).unwrap_or("closed").to_string(),
                });
            }
            "install-progress" => {
                if let Some(progress) = AgentInstallProgress::from_json(&Value::Object(message.clone())) {
                    let _ = self.install_tx.send(progress);
                }
            }
            _ => {}
        }
    }

    fn down(&self) {
        self.feeds.down();
        *self.socket.lock().unwrap() = None;
        let pending: Vec<_> = self.pending.lock().unwrap().drain().collect();
        for (_, tx) in pending {
            let _ = tx.send(Err(DshError::Transport {
                message: "agent channel dropped".into(),
                cause: None,
            }));
        }
        if !self.closed.load(Ordering::SeqCst) {
            let _ = self.pushes_tx.send(AgentChannelPush::Down);
        }
    }

    pub async fn dispose(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.feeds.dispose();
        let socket = self.socket.lock().unwrap().take();
        if let Some(socket) = socket {
            socket.close().await;
        }
    }

    // -----------------------------------------------------------------------
    // Operations

    pub async fn list(
        &self,
        lang: &str,
        refresh: bool,
        only: Option<&[String]>,
        mode: Option<&str>,
        wsl: Option<bool>,
    ) -> DshResult<AgentBackendsSnapshot> {
        let mut args = Map::new();
        args.insert("lang".into(), Value::String(lang.into()));
        args.insert("refresh".into(), Value::Bool(refresh));
        if let Some(only) = only {
            args.insert(
                "only".into(),
                Value::Array(only.iter().map(|s| Value::String(s.clone())).collect()),
            );
        }
        if let Some(mode) = mode.filter(|m| !m.is_empty()) {
            args.insert("mode".into(), Value::String(mode.into()));
        }
        if let Some(wsl) = wsl {
            args.insert("wsl".into(), Value::Bool(wsl));
        }
        let value = self.request("list", args, Duration::from_secs(90)).await?;
        AgentBackendsSnapshot::from_json(&value)
            .ok_or_else(|| DshError::Protocol("agent-backends: invalid snapshot".into()))
    }

    /// Whether the Host links as a node; asked once per connection, when a
    /// session is first read. False for good once an older Host has said no.
    /// Whether the Host links as a node; asked once per connection, when a
    /// session is first read. False for good once an older Host has said no.
    async fn link(&self) -> DshResult<bool> {
        if let Some(linked) = *self.linked.lock().unwrap() {
            return Ok(linked);
        }
        let _guard = self.link_guard.lock().await;
        if let Some(linked) = *self.linked.lock().unwrap() {
            return Ok(linked);
        }
        let linked = self.do_link().await.unwrap_or(false);
        *self.linked.lock().unwrap() = Some(linked);
        Ok(linked)
    }


    async fn do_link(&self) -> DshResult<bool> {
        let node_id = self.feeds.node().id.clone();
        let value = self
            .request(
                "link",
                json!({"node": node_id}).as_object().unwrap().clone(),
                Duration::from_secs(90),
            )
            .await?;
        let Some(host) = value.as_object().and_then(|m| as_string(m.get("node"))) else {
            return Ok(false);
        };
        let socket = self.open().await?;
        let channel = self.upgrade();
        self.feeds.linked(
            &host,
            Arc::new(move |frame| {
                channel.socket_send(serde_json::to_string(&Value::Array(frame)).unwrap());
            }),
        );
        Ok(self.feeds.is_linked())
    }

    fn socket_send(&self, text: String) {
        if let Some(socket) = self.socket.lock().unwrap().clone() {
            socket.send_text(text);
        }
    }

    /// A session as `op` answers it: read as a feed where the Host links,
    /// else with its whole log in the answer.
    async fn attachment(&self, op: &str, mut args: Map<String, Value>) -> DshResult<AgentAttachment> {
        if !self.link().await.unwrap_or(false) {
            let value = self.request(op, args, Duration::from_secs(90)).await?;
            return AgentAttachment::from_json(&value)
                .ok_or_else(|| DshError::Protocol("agent-backends: invalid attachment".into()));
        }
        args.insert("feed".into(), Value::Bool(true));
        let value = self.request(op, args, Duration::from_secs(90)).await?;
        let Some(view) = value.as_object().cloned() else {
            return Err(DshError::Protocol("agent-backends: invalid attachment view".into()));
        };
        self.feeds.follow(&view, Duration::from_secs(90)).await
    }

    /// A null `cwd` starts in the Host's home folder.
    pub async fn create(
        &self,
        backend: &str,
        cwd: Option<&str>,
        lang: &str,
        mode: Option<&str>,
    ) -> DshResult<AgentAttachment> {
        let mut target = Map::new();
        target.insert("kind".into(), Value::String("create".into()));
        if let Some(cwd) = cwd {
            target.insert("cwd".into(), Value::String(cwd.into()));
        }
        let mut args = Map::new();
        args.insert("backend".into(), Value::String(backend.into()));
        args.insert("target".into(), Value::Object(target));
        args.insert("lang".into(), Value::String(lang.into()));
        if let Some(mode) = mode {
            args.insert("mode".into(), Value::String(mode.into()));
        }
        self.attachment("open", args).await
    }

    pub async fn resume(
        &self,
        backend: &str,
        session_id: &str,
        cwd: Option<&str>,
        lang: &str,
        mode: Option<&str>,
    ) -> DshResult<AgentAttachment> {
        let mut target = Map::new();
        target.insert("kind".into(), Value::String("resume".into()));
        target.insert("sessionId".into(), Value::String(session_id.into()));
        if let Some(cwd) = cwd {
            target.insert("cwd".into(), Value::String(cwd.into()));
        }
        let mut args = Map::new();
        args.insert("backend".into(), Value::String(backend.into()));
        args.insert("target".into(), Value::Object(target));
        args.insert("lang".into(), Value::String(lang.into()));
        if let Some(mode) = mode {
            args.insert("mode".into(), Value::String(mode.into()));
        }
        self.attachment("open", args).await
    }

    pub async fn preview(
        &self,
        backend: &str,
        session_id: &str,
        cwd: Option<&str>,
        limit: Option<i64>,
    ) -> DshResult<Option<AgentSessionPreview>> {
        let mut args = Map::new();
        args.insert("backend".into(), Value::String(backend.into()));
        args.insert("sessionId".into(), Value::String(session_id.into()));
        if let Some(cwd) = cwd {
            args.insert("cwd".into(), Value::String(cwd.into()));
        }
        if let Some(limit) = limit {
            args.insert("limit".into(), Value::Number(limit.into()));
        }
        let value = self
            .request("preview", args, Duration::from_secs(20))
            .await?;
        Ok(value.as_object().and_then(|_| AgentSessionPreview::from_json(&value)))
    }

    pub async fn attach(&self, key: &str) -> DshResult<AgentAttachment> {
        self.attachment(
            "attach",
            json!({"key": key}).as_object().unwrap().clone(),
        )
        .await
    }

    pub async fn detach(&self, key: &str) -> DshResult<()> {
        self.feeds.leave(key);
        self.request(
            "detach",
            json!({"key": key}).as_object().unwrap().clone(),
            Duration::from_secs(90),
        )
        .await?;
        Ok(())
    }

    /// Ends the session on the Host (its process stops).
    pub async fn close(&self, key: &str) -> DshResult<()> {
        self.request(
            "close",
            json!({"key": key}).as_object().unwrap().clone(),
            Duration::from_secs(90),
        )
        .await?;
        Ok(())
    }

    /// Ends every live session of `backend` (all backends when `None`),
    /// working ones too; how many there were.
    pub async fn close_all(&self, backend: Option<&str>) -> DshResult<i64> {
        let mut args = Map::new();
        if let Some(backend) = backend {
            args.insert("backend".into(), Value::String(backend.into()));
        }
        let value = self.request("close-all", args, Duration::from_secs(90)).await?;
        Ok(as_int(value.as_object().and_then(|m| m.get("closed"))).unwrap_or(0))
    }

    /// The Host's session limits and scan preferences; given a value, sets it first.
    pub async fn settings(
        &self,
        idle_minutes: Option<i64>,
        max_live: Option<i64>,
        scan_wsl: Option<bool>,
    ) -> DshResult<AgentHostSettings> {
        let mut args = Map::new();
        if let Some(v) = idle_minutes {
            args.insert("idleMinutes".into(), Value::Number(v.into()));
        }
        if let Some(v) = max_live {
            args.insert("maxLive".into(), Value::Number(v.into()));
        }
        if let Some(v) = scan_wsl {
            args.insert("scanWsl".into(), Value::Bool(v));
        }
        let value = self.request("settings", args, Duration::from_secs(90)).await?;
        AgentHostSettings::from_json(&value)
            .ok_or_else(|| DshError::Protocol("agent-backends: invalid settings".into()))
    }

    /// Enables or disables WSL CLI discovery on this Host.
    pub async fn set_agent_host_scan_wsl(&self, enabled: bool) -> DshResult<AgentHostSettings> {
        self.settings(None, None, Some(enabled)).await
    }

    /// Sets or clears (`path` null or empty) a built-in backend's custom CLI
    /// path override.
    pub async fn set_agent_backend_path(
        &self,
        backend_id: &str,
        path: Option<&str>,
    ) -> DshResult<crate::agent_backends::AgentBackendPathResult> {
        let value = self
            .request(
                "backend-path-set",
                json!({"backend": backend_id, "path": path})
                    .as_object()
                    .unwrap()
                    .clone(),
                Duration::from_secs(30),
            )
            .await?;
        crate::agent_backends::AgentBackendPathResult::from_json(&value)
            .ok_or_else(|| DshError::Protocol("agent-backends: invalid path result".into()))
    }

    pub async fn submit(
        &self,
        key: &str,
        text: &str,
        client_message_id: &str,
        placement: &str,
        images: &[crate::agent_backends::AgentInputImage],
    ) -> DshResult<AgentSubmitReceipt> {
        let mut input = Map::new();
        input.insert("text".into(), Value::String(text.into()));
        input.insert("clientMessageId".into(), Value::String(client_message_id.into()));
        if !images.is_empty() {
            input.insert(
                "images".into(),
                Value::Array(images.iter().map(|i| Value::Object(i.to_json())).collect()),
            );
        }
        let value = self
            .request(
                "submit",
                json!({"key": key, "input": Value::Object(input), "placement": placement})
                    .as_object()
                    .unwrap()
                    .clone(),
                Duration::from_secs(90),
            )
            .await?;
        AgentSubmitReceipt::from_json(&value)
            .ok_or_else(|| DshError::Protocol("agent-backends: invalid submit receipt".into()))
    }

    pub async fn cancel(
        &self,
        key: &str,
        turn: Option<&crate::agent_backends::AgentTurnTarget>,
    ) -> DshResult<()> {
        let mut args = Map::new();
        args.insert("key".into(), Value::String(key.into()));
        if let Some(turn) = turn {
            args.insert(
                "turn".into(),
                json!({"instanceId": turn.instance_id, "turnToken": turn.turn_token}),
            );
        }
        self.request("cancel", args, Duration::from_secs(90)).await?;
        Ok(())
    }

    pub async fn compact(&self, key: &str) -> DshResult<()> {
        self.request(
            "compact",
            json!({"key": key}).as_object().unwrap().clone(),
            Duration::from_secs(5 * 60),
        )
        .await?;
        Ok(())
    }

    pub async fn init(&self, key: &str) -> DshResult<()> {
        self.request(
            "init",
            json!({"key": key}).as_object().unwrap().clone(),
            Duration::from_secs(90),
        )
        .await?;
        Ok(())
    }

    pub async fn context_usage(&self, key: &str, full: bool) -> DshResult<AgentContextUsage> {
        let value = self
            .request(
                "context-usage",
                json!({"key": key, "full": full}).as_object().unwrap().clone(),
                Duration::from_secs(90),
            )
            .await?;
        AgentContextUsage::from_json(&value)
            .ok_or_else(|| DshError::Protocol("agent-backends: invalid context usage".into()))
    }

    pub async fn rename(&self, key: &str, title: &str) -> DshResult<()> {
        self.request(
            "rename",
            json!({"key": key, "title": title}).as_object().unwrap().clone(),
            Duration::from_secs(90),
        )
        .await?;
        Ok(())
    }

    pub async fn install_backend(&self, backend: &str) -> DshResult<crate::agent_backends::AgentInstallResult> {
        let value = self
            .request(
                "install",
                json!({"backend": backend}).as_object().unwrap().clone(),
                Duration::from_secs(10 * 60),
            )
            .await?;
        crate::agent_backends::AgentInstallResult::from_json(&value)
            .ok_or_else(|| DshError::Protocol("agent-backends: invalid install result".into()))
    }
}

/// One WebSocket: outbound text frames through `sender`; inbound frames are
/// dispatched to the channel by a reader task.
pub struct AgentSocket {
    sender: tokio::sync::mpsc::UnboundedSender<tokio_tungstenite::tungstenite::Message>,
    inbound: Mutex<Option<tokio::sync::mpsc::UnboundedReceiver<String>>>,
    closed: AtomicBool,
}

impl AgentSocket {
    fn from_stream(
        stream: tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        _connection: Arc<DshConnection>,
    ) -> Arc<Self> {
        let (sender, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let (in_tx, in_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        let socket = Arc::new(AgentSocket {
            sender,
            inbound: Mutex::new(Some(in_rx)),
            closed: AtomicBool::new(false),
        });
        let mut stream = stream;
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    outgoing = rx.recv() => {
                        match outgoing {
                            Some(tokio_tungstenite::tungstenite::Message::Close(_)) => {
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
                            Some(Ok(tokio_tungstenite::tungstenite::Message::Text(text))) => {
                                let _ = in_tx.send(text.to_string());
                            }
                            Some(Ok(tokio_tungstenite::tungstenite::Message::Close(_))) | None => break,
                            Some(Ok(_)) => {}
                            Some(Err(_)) => break,
                        }
                    }
                }
            }
            let _ = stream.close(None).await;
        });
        socket
    }

    fn start_reader(&self, channel: Arc<AgentChannel>) {
        let Some(mut inbound) = self.inbound.lock().unwrap().take() else {
            return;
        };
        tokio::spawn(async move {
            while let Some(text) = inbound.recv().await {
                channel.on_message(&text);
            }
            channel.down();
        });
    }

    fn send_text(&self, text: String) {
        let _ = self
            .sender
            .send(tokio_tungstenite::tungstenite::Message::Text(text.into()));
    }

    async fn close(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        let _ = self
            .sender
            .send(tokio_tungstenite::tungstenite::Message::Close(None));
    }
}
