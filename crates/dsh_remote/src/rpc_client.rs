//! Remote RPC correlation over the secure channel, ported from
//! `packages/dsh_remote`'s `channel/rpc_client.dart`.
//!
//! Request/response correlation by message id, events fan-out, deadlines.
//! Every request gets exactly one outcome; late responses are dropped.

use crate::protocol::{
    decode_wire_json, RpcErrorPayload, RemoteMessage, ProtocolError, LARGE_SECURE_MESSAGE_BYTES,
};
use crate::secure_channel::{SecureChannel, SecureChannelClosed};
use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, oneshot};

/// Maximum in-flight RPCs per connection (protocol limit).
pub const MAX_PENDING_RPC: usize = 128;

/// A Remote RPC failed. Host refusals carry the Host's `rpc.error` code
/// (`METHOD_NOT_ALLOWED`, `RPC_TIMEOUT`, `RESPONSE_TOO_LARGE`,
/// `RATE_LIMITED`, `TERMINAL_DISABLED`, ...); local failures use
/// `RPC_TIMEOUT` ([`RemoteRpcException::is_local`]) or `TRANSPORT_CLOSED` /
/// `CLIENT_CLOSED`.
#[derive(Debug, Clone, PartialEq)]
pub struct RemoteRpcException {
    pub code: String,
    pub message: String,
    pub details: Option<serde_json::Value>,
    pub retryable: bool,
    /// Raised on this side (deadline, channel loss), not by the Host.
    pub is_local: bool,
}

impl RemoteRpcException {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        RemoteRpcException {
            code: code.into(),
            message: message.into(),
            details: None,
            retryable: false,
            is_local: false,
        }
    }

    pub fn is_transport_closed(&self) -> bool {
        self.code == "TRANSPORT_CLOSED" || self.code == "CLIENT_CLOSED"
    }
}

impl fmt::Display for RemoteRpcException {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "RemoteRpcException({}{}): {}",
            self.code,
            if self.is_local { ", local" } else { "" },
            self.message
        )
    }
}

impl std::error::Error for RemoteRpcException {}

/// `event` message payload: `{event, data, seq?, sessionId?}`.
#[derive(Debug, Clone, PartialEq)]
pub struct RemoteEvent {
    pub event: String,
    pub data: serde_json::Value,
    pub seq: Option<i64>,
}

struct Pending {
    method: String,
    tx: oneshot::Sender<Result<serde_json::Value, RemoteRpcException>>,
    timer: tokio::task::JoinHandle<()>,
}

struct RpcInner {
    pending: HashMap<String, Pending>,
    done: Option<SecureChannelClosed>,
    since_inbound: Instant,
}

pub struct RemoteRpcClient {
    channel: Arc<SecureChannel>,
    default_timeout: Duration,
    inner: Mutex<RpcInner>,
    events_tx: broadcast::Sender<RemoteEvent>,
    done_tx: tokio::sync::Mutex<Option<tokio::sync::oneshot::Sender<SecureChannelClosed>>>,
}

impl RemoteRpcClient {
    pub fn new(channel: Arc<SecureChannel>, default_timeout: Duration) -> Arc<Self> {
        let (events_tx, _) = broadcast::channel(256);
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let client = Arc::new(RemoteRpcClient {
            channel,
            default_timeout,
            inner: Mutex::new(RpcInner {
                pending: HashMap::new(),
                done: None,
                since_inbound: Instant::now(),
            }),
            events_tx,
            done_tx: tokio::sync::Mutex::new(Some(done_tx)),
        });
        let this = client.clone();
        std::mem::drop(done_rx);
        tokio::spawn(async move {
            this.register_listeners().await;
        });
        client
    }

    async fn register_listeners(self: &Arc<Self>) {
        let this_msg = self.clone();
        let this_closed = self.clone();
        self.channel
            .listen(
                Arc::new(move |bytes| {
                    let this = this_msg.clone();
                    tokio::spawn(async move {
                        this.on_message(bytes).await;
                    });
                }),
                Arc::new(move |reason| {
                    let this = this_closed.clone();
                    tokio::spawn(async move {
                        this.on_closed(reason).await;
                    });
                }),
            )
            .await;
    }

    /// Events in arrival order. Subscribe before the RPC that triggers them.
    pub fn events(&self) -> broadcast::Receiver<RemoteEvent> {
        self.events_tx.subscribe()
    }

    pub fn is_closed(&self) -> bool {
        self.inner.lock().unwrap().done.is_some()
    }

    pub fn channel(&self) -> &Arc<SecureChannel> {
        &self.channel
    }

    /// Time since the Host last sent anything (a reply, event or stream frame).
    pub fn since_inbound(&self) -> Duration {
        self.inner.lock().unwrap().since_inbound.elapsed()
    }

    /// Run once after describe and before exposing this authenticated session.
    pub async fn negotiate_secure_messages(self: &Arc<Self>, capabilities: &[String]) -> Result<(), RemoteRpcException> {
        if !capabilities.iter().any(|c| c == "remote.secure.16m.v1")
            || self.channel.max_message_bytes().await == LARGE_SECURE_MESSAGE_BYTES
        {
            return Ok(());
        }
        match self
            .call(
                "remote.secure.negotiate",
                serde_json::json!({"maxMessageBytes": LARGE_SECURE_MESSAGE_BYTES}),
                Some(Duration::from_secs(5)),
            )
            .await
        {
            Ok(_) => Ok(()),
            Err(error)
                if !error.is_local
                    && (error.code == "METHOD_NOT_FOUND" || error.code == "FEATURE_NOT_SUPPORTED") =>
            {
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    pub async fn call(
        self: &Arc<Self>,
        method: &str,
        params: serde_json::Value,
        timeout: Option<Duration>,
    ) -> Result<serde_json::Value, RemoteRpcException> {
        if self.is_closed() {
            return Err(RemoteRpcException {
                code: "TRANSPORT_CLOSED".into(),
                message: format!("RPC {method}: the remote channel is closed."),
                details: None,
                retryable: false,
                is_local: true,
            });
        }
        if self.inner.lock().unwrap().pending.len() >= MAX_PENDING_RPC {
            return Err(RemoteRpcException {
                code: "RATE_LIMITED".into(),
                message: "Too many pending remote RPCs.".into(),
                details: None,
                retryable: true,
                is_local: true,
            });
        }
        let request = RemoteMessage::rpc_request(method, params);
        let deadline = timeout.unwrap_or(self.default_timeout);
        let (tx, rx) = oneshot::channel();
        let id = request.id.clone();
        let id_for_timer = id.clone();
        let id_for_check = id.clone();
        let this = self.clone();
        let method_owned = method.to_string();
        let timer = tokio::spawn(async move {
            tokio::time::sleep(deadline).await;
            this.reject(
                &id_for_timer,
                RemoteRpcException {
                    code: "RPC_TIMEOUT".into(),
                    message: format!("RPC {method_owned} timed out after {} ms.", deadline.as_millis()),
                    details: None,
                    retryable: true,
                    is_local: true,
                },
            )
            .await;
        });
        self.inner.lock().unwrap().pending.insert(
            id,
            Pending {
                method: method.to_string(),
                tx,
                timer,
            },
        );
        let encoded = match request.encode() {
            Ok(encoded) => encoded,
            Err(_) => {
                self.take(&id_for_check);
                return Err(RemoteRpcException::new(
                    "INVALID_MESSAGE",
                    "RPC request could not be encoded.",
                ));
            }
        };
        let send_channel = self.channel.clone();
        let this_send = self.clone();
        let this_send_check = this_send.clone();
        let request_id_for_check = id_for_check.clone();
        let request_id = id_for_check;
        tokio::spawn(async move {
            let can_send = Arc::new(move || this_send_check.is_pending(&request_id_for_check));
            if let Err(error) = send_channel.send(encoded, Some(can_send)).await {
                this_send
                    .reject(
                        &request_id,
                        if error.code == "FRAME_TOO_LARGE" {
                            RemoteRpcException {
                                code: "FRAME_TOO_LARGE".into(),
                                message: error.message,
                                details: None,
                                retryable: false,
                                is_local: true,
                            }
                        } else {
                            RemoteRpcException {
                                code: "TRANSPORT_CLOSED".into(),
                                message: format!("RPC send failed: {error}"),
                                details: None,
                                retryable: true,
                                is_local: true,
                            }
                        },
                    )
                    .await;
            }
        });
        rx.await.map_err(|_| RemoteRpcException {
            code: "TRANSPORT_CLOSED".into(),
            message: format!("RPC {method} ended: channel closed."),
            details: None,
            retryable: true,
            is_local: true,
        })?
    }

    fn is_pending(&self, request_id: &str) -> bool {
        self.inner.lock().unwrap().pending.contains_key(request_id)
    }

    fn take(&self, request_id: &str) -> Option<Pending> {
        self.inner.lock().unwrap().pending.remove(request_id)
    }

    async fn reject(self: &Arc<Self>, request_id: &str, error: RemoteRpcException) {
        if let Some(pending) = self.take(request_id) {
            pending.timer.abort();
            let _ = pending.tx.send(Err(error));
        }
    }

    async fn on_message(self: &Arc<Self>, bytes: Vec<u8>) {
        self.inner.lock().unwrap().since_inbound = Instant::now();
        let message = match RemoteMessage::decode(&bytes) {
            Ok(message) => message,
            Err(error) => {
                let reason = SecureChannelClosed::new(
                    "SECURE_CHANNEL_FAILED",
                    format!("Invalid Remote message: {error}"),
                );
                self.channel.close(Some(reason.clone())).await;
                self.on_closed(reason).await;
                return;
            }
        };
        match message.type_.as_str() {
            "rpc.response" => {
                let Some(payload) = message.payload.as_object() else {
                    return;
                };
                let Some(request_id) = payload.get("requestId").and_then(|v| v.as_str()) else {
                    return;
                };
                let Some(pending) = self.take(request_id) else {
                    return;
                };
                pending.timer.abort();
                if pending.method == "remote.secure.negotiate" {
                    let max_bytes = payload
                        .get("result")
                        .and_then(|r| r.as_object())
                        .and_then(|r| r.get("maxMessageBytes"))
                        .and_then(|v| v.as_i64());
                    if max_bytes != Some(LARGE_SECURE_MESSAGE_BYTES as i64) {
                        let _ = pending.tx.send(Err(RemoteRpcException::new(
                            "INVALID_MESSAGE",
                            "The Host returned an invalid secure message limit.",
                        )));
                        return;
                    }
                    // The next fragment can arrive synchronously, before the
                    // caller resumes.
                    self.channel.enable_large_messages().await;
                }
                let _ = pending.tx.send(Ok(payload.get("result").cloned().unwrap_or_default()));
            }
            "rpc.error" => {
                let Ok(error) = RpcErrorPayload::parse(&message.payload) else {
                    return;
                };
                if let Some(pending) = self.take(&error.request_id) {
                    pending.timer.abort();
                    let _ = pending.tx.send(Err(RemoteRpcException {
                        code: error.code,
                        message: error.message,
                        details: error.details,
                        retryable: error.retryable.unwrap_or(false),
                        is_local: false,
                    }));
                }
            }
            "event" => {
                let Some(payload) = message.payload.as_object() else {
                    return;
                };
                let Some(name) = payload.get("event").and_then(|v| v.as_str()) else {
                    return;
                };
                let _ = self.events_tx.send(RemoteEvent {
                    event: name.to_string(),
                    data: payload.get("data").cloned().unwrap_or_default(),
                    seq: payload.get("seq").and_then(|v| v.as_i64()),
                });
            }
            _ => {
                // rpc.request from the Host is not part of the client contract.
            }
        }
    }

    async fn on_closed(self: &Arc<Self>, reason: SecureChannelClosed) {
        let pending: Vec<(String, Pending)> = {
            let mut inner = self.inner.lock().unwrap();
            if inner.done.is_some() {
                return;
            }
            inner.done = Some(reason.clone());
            inner.pending.drain().collect()
        };
        if let Some(tx) = self.done_tx.lock().await.take() {
            let _ = tx.send(reason.clone());
        }
        let code = if reason.code == "CLIENT_CLOSED" {
            "CLIENT_CLOSED"
        } else {
            "TRANSPORT_CLOSED"
        };
        for (id, pending) in pending {
            pending.timer.abort();
            let _ = pending.tx.send(Err(RemoteRpcException {
                code: code.into(),
                message: format!("RPC {} ended: {}", pending.method, reason.message),
                details: None,
                retryable: reason.retryable,
                is_local: true,
            }));
            let _ = id;
        }
    }

    pub async fn close(self: &Arc<Self>) {
        self.channel.close(None).await;
        self.on_closed(SecureChannelClosed {
            code: "CLIENT_CLOSED".into(),
            message: "The client closed the remote connection.".into(),
            retryable: false,
        })
        .await;
    }
}

/// Kept for API parity with the Dart `RemoteRpcClient.done` future.
impl RemoteRpcClient {
    /// Completes once when the channel is gone.
    pub async fn done(&self) -> SecureChannelClosed {
        loop {
            if let Some(reason) = self.inner.lock().unwrap().done.clone() {
                return reason;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

#[allow(dead_code)]
fn _unused(_: ProtocolError) {}
#[allow(dead_code)]
fn _unused_json(_: serde_json::Value) {
    let _ = decode_wire_json("{}");
}
