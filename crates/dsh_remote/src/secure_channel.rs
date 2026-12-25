//! Client-side Noise IK channel over a [`SecureHandshakeTransport`], ported
//! from `packages/dsh_remote`'s `channel/secure_channel.dart`.
//!
//! * Handshake: client = initiator, both payloads empty, 10 s deadline; the
//!   Host's static key must equal the pinned `host_identity_key`.
//! * Sending: Remote message bytes (4 MiB, negotiated 16 MiB) → DSHF
//!   fragments (> 48 KiB) → one Noise message each, sent strictly in nonce
//!   order.
//! * Receiving: the Relay `counter` must equal the next Noise receive nonce;
//!   any duplicate, gap, reorder, forgery or framing error closes the
//!   channel (fail closed). There is no rekey (upstream roadmap).

use crate::crypto::{create_noise_prologue, NoiseIkSession, NoiseRole};
use crate::protocol::SecureMessageCodec;
use crate::transport::{RemoteTransportClosed, SecureHandshakeTransport};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex as AsyncMutex;

/// Why a secure channel ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecureChannelClosed {
    /// `SECURE_CHANNEL_FAILED` (decrypt, replay, reorder, framing),
    /// `PEER_IDENTITY_MISMATCH`, or the transport's code
    /// ([`RemoteTransportClosed::code`]).
    pub code: String,
    pub message: String,
    pub retryable: bool,
}

impl SecureChannelClosed {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        SecureChannelClosed {
            code: code.into(),
            message: message.into(),
            retryable: true,
        }
    }
}

impl std::fmt::Display for SecureChannelClosed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SecureChannelClosed({}): {}", self.code, self.message)
    }
}

/// Establishment failure, mirroring Dart's `SecureChannelException`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecureChannelException {
    pub code: String,
    pub message: String,
    pub retryable: bool,
}

impl SecureChannelException {
    pub fn new(code: impl Into<String>, message: impl Into<String>, retryable: bool) -> Self {
        SecureChannelException {
            code: code.into(),
            message: message.into(),
            retryable,
        }
    }
}

impl std::fmt::Display for SecureChannelException {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SecureChannelException({}): {}", self.code, self.message)
    }
}

impl std::error::Error for SecureChannelException {}

struct ChannelInner {
    noise: NoiseIkSession,
    incoming: SecureMessageCodec,
    outgoing: SecureMessageCodec,
    closed: bool,
    closed_reason: Option<SecureChannelClosed>,
    backlog: Vec<Vec<u8>>,
    on_message: Option<Arc<dyn Fn(Vec<u8>) + Send + Sync>>,
    on_closed: Option<Arc<dyn Fn(SecureChannelClosed) + Send + Sync>>,
    handshake_tx: Option<tokio::sync::oneshot::Sender<Result<(), SecureChannelException>>>,
}

pub struct SecureChannel {
    transport: Arc<dyn SecureHandshakeTransport>,
    inner: AsyncMutex<ChannelInner>,
    send_tail: AsyncMutex<()>,
}

impl SecureChannel {
    /// Establishes a channel: verifies the transport binding, builds the
    /// Noise session, and runs the two-message handshake.
    pub async fn establish(
        transport: Arc<dyn SecureHandshakeTransport>,
        client_device_id: &str,
        client_private_key: &str,
        client_public_key: &str,
        host_device_id: &str,
        host_identity_key: &str,
        timeout: Duration,
    ) -> Result<Arc<Self>, SecureChannelException> {
        let info = transport.info();
        if info.local_device_id != client_device_id || info.remote_device_id != host_device_id {
            let _ = transport.close().await;
            return Err(SecureChannelException::new(
                "SECURE_CHANNEL_FAILED",
                "The relay connection is bound to an unexpected device.",
                false,
            ));
        }
        let prologue = create_noise_prologue(&info.connection_id, host_device_id, client_device_id)
            .map_err(|e| SecureChannelException::new(e.code, e.message, false))?;
        let noise = NoiseIkSession::new(
            NoiseRole::Initiator,
            client_private_key,
            client_public_key,
            host_identity_key,
            &prologue,
            None,
        )
        .map_err(|e| {
            let _ = transport;
            SecureChannelException::new(e.code, e.message, false)
        })?;
        let channel = Arc::new(SecureChannel {
            transport,
            inner: AsyncMutex::new(ChannelInner {
                noise,
                incoming: SecureMessageCodec::new(),
                outgoing: SecureMessageCodec::new(),
                closed: false,
                closed_reason: None,
                backlog: Vec::new(),
                on_message: None,
                on_closed: None,
                handshake_tx: None,
            }),
            send_tail: AsyncMutex::new(()),
        });
        channel.handshake(timeout).await?;
        Ok(channel)
    }

    pub fn is_closed(&self) -> bool {
        self.inner
            .try_lock()
            .map(|inner| inner.closed)
            .unwrap_or(false)
    }

    pub async fn closed_reason(&self) -> Option<SecureChannelClosed> {
        self.inner.lock().await.closed_reason.clone()
    }

    pub async fn max_message_bytes(&self) -> usize {
        self.inner.lock().await.outgoing.max_message_bytes()
    }

    pub async fn enable_large_messages(&self) {
        let mut inner = self.inner.lock().await;
        inner.incoming.enable_large_messages();
        inner.outgoing.enable_large_messages();
    }

    /// Registers the receiver. Messages decrypted earlier are delivered now.
    /// `on_closed` fires once (also immediately if already closed).
    pub async fn listen(
        &self,
        on_message: Arc<dyn Fn(Vec<u8>) + Send + Sync>,
        on_closed: Arc<dyn Fn(SecureChannelClosed) + Send + Sync>,
    ) {
        let mut inner = self.inner.lock().await;
        inner.on_message = Some(on_message.clone());
        inner.on_closed = Some(on_closed.clone());
        let backlog = std::mem::take(&mut inner.backlog);
        let reason = inner.closed_reason.clone();
        drop(inner);
        for message in backlog {
            on_message(message);
        }
        if let Some(reason) = reason {
            on_closed(reason);
        }
    }

    /// Sends one Remote message. Calls are serialized; a failure closes the
    /// channel. `can_send` may retire a queued message before its first
    /// fragment is encoded/encrypted. It is not checked again once sending
    /// has started.
    pub async fn send(
        &self,
        message: Vec<u8>,
        can_send: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    ) -> Result<(), SecureChannelException> {
        let _guard = self.send_tail.lock().await;
        if can_send.is_some_and(|check| !check()) {
            return Ok(());
        }
        self.send_now(message).await
    }

    async fn send_now(&self, message: Vec<u8>) -> Result<(), SecureChannelException> {
        let (is_closed, reason) = {
            let inner = self.inner.lock().await;
            (inner.closed, inner.closed_reason.clone())
        };
        if is_closed {
            return Err(SecureChannelException::new(
                reason.map(|r| r.code).unwrap_or_else(|| "SECURE_CHANNEL_FAILED".into()),
                "The secure channel is closed.",
                false,
            ));
        }
        let frames = {
            let mut inner = self.inner.lock().await;
            match inner.outgoing.encode(&message) {
                Ok(frames) => frames,
                Err(e) => {
                    if e.code == Some("FRAME_TOO_LARGE") {
                        return Err(SecureChannelException::new(
                            "FRAME_TOO_LARGE",
                            e.message,
                            false,
                        ));
                    }
                    self.fail(SecureChannelClosed::new("SECURE_CHANNEL_FAILED", e.to_string()))
                        .await;
                    return Err(SecureChannelException::new(
                        "SECURE_CHANNEL_FAILED",
                        e.to_string(),
                        true,
                    ));
                }
            }
        };
        for fragment in &frames {
            let (counter, encrypted) = {
                let mut inner = self.inner.lock().await;
                let counter = inner.noise.sending_counter();
                let encrypted = inner.noise.encrypt(fragment).map_err(|e| {
                    SecureChannelException::new(e.code, e.message, false)
                })?;
                (counter, encrypted)
            };
            if let Err(e) = self.transport.send(&encrypted, counter).await {
                self.fail(SecureChannelClosed::new(e.code.clone(), e.message.clone()))
                    .await;
                return Err(SecureChannelException::new(e.code, e.message, e.retryable));
            }
        }
        Ok(())
    }

    async fn handshake(self: &Arc<Self>, timeout: Duration) -> Result<(), SecureChannelException> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.inner.lock().await.handshake_tx = Some(tx);
        let this_data = self.clone();
        let this_handshake = self.clone();
        let this_closed = self.clone();
        self.transport.listen(
            Arc::new(move |ciphertext, counter| {
                let this = this_data.clone();
                tokio::spawn(async move {
                    this.on_data(ciphertext, counter).await;
                });
            }),
            Arc::new(move |step, data| {
                let this = this_handshake.clone();
                tokio::spawn(async move {
                    this.on_handshake_message(step, data).await;
                });
            }),
            Arc::new(move |reason| {
                let this = this_closed.clone();
                tokio::spawn(async move {
                    this.on_transport_closed(reason).await;
                });
            }),
        );
        let first = {
            let mut inner = self.inner.lock().await;
            inner.noise.write_handshake(&[]).map_err(|e| {
                SecureChannelException::new(e.code, e.message, false)
            })?
        };
        if let Err(e) = self.transport.send_handshake(1, &first).await {
            self.fail(SecureChannelClosed::new(e.code.clone(), e.message.clone()))
                .await;
            return Err(SecureChannelException::new(e.code, e.message, e.retryable));
        }
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(Ok(()))) => Ok(()),
            Ok(Ok(Err(e))) => Err(e),
            Ok(Err(_)) => Err(SecureChannelException::new(
                "SECURE_CHANNEL_FAILED",
                "Noise IK handshake timed out.",
                true,
            )),
            Err(_) => {
                self.fail(SecureChannelClosed::new(
                    "SECURE_CHANNEL_FAILED",
                    "Noise IK handshake timed out.",
                ))
                .await;
                Err(SecureChannelException::new(
                    "SECURE_CHANNEL_FAILED",
                    "Noise IK handshake timed out.",
                    true,
                ))
            }
        }
    }

    async fn on_handshake_message(self: &Arc<Self>, step: u32, data: Vec<u8>) {
        let mut inner = self.inner.lock().await;
        if inner.closed || inner.noise.complete() {
            return;
        }
        if step != 2 {
            let reason = SecureChannelClosed::new(
                "SECURE_CHANNEL_FAILED",
                "Noise IK responder sent an out-of-order handshake message.",
            );
            self.fail(reason).await;
            return;
        }
        let outcome = match inner.noise.read_handshake(&data) {
            Ok(_) if inner.noise.complete() => Ok(()),
            Ok(_) => Err(SecureChannelException::new(
                "SECURE_CHANNEL_FAILED",
                "Noise IK handshake did not complete.",
                true,
            )),
            Err(e) => Err(SecureChannelException::new(
                if e.code == "PEER_IDENTITY_MISMATCH" {
                    "PEER_IDENTITY_MISMATCH"
                } else {
                    "SECURE_CHANNEL_FAILED"
                },
                e.message,
                e.code != "PEER_IDENTITY_MISMATCH",
            )),
        };
        let tx = inner.handshake_tx.take();
        drop(inner);
        if let Some(tx) = tx {
            let _ = tx.send(outcome.clone());
        }
        if let Err(e) = outcome {
            self.fail(SecureChannelClosed {
                code: e.code,
                message: e.message,
                retryable: e.retryable,
            })
            .await;
        }
    }

    async fn on_data(self: &Arc<Self>, ciphertext: Vec<u8>, counter: Option<u64>) {
        let mut inner = self.inner.lock().await;
        if inner.closed {
            return;
        }
        if !inner.noise.complete() {
            self.fail(SecureChannelClosed::new(
                "SECURE_CHANNEL_FAILED",
                "Ciphertext arrived before the Noise handshake completed.",
            ))
            .await;
            return;
        }
        if let Some(counter) = counter {
            if counter != inner.noise.receiving_counter() {
                self.fail(SecureChannelClosed::new(
                    "SECURE_CHANNEL_FAILED",
                    "Relay counter is duplicated or out of order.",
                ))
                .await;
                return;
            }
        }
        let plaintext = match inner.noise.decrypt(&ciphertext) {
            Ok(plaintext) => plaintext,
            Err(e) => {
                self.fail(SecureChannelClosed::new(
                    "SECURE_CHANNEL_FAILED",
                    format!("Secure channel input rejected: {e}"),
                ))
                .await;
                return;
            }
        };
        let decoded = match inner.incoming.decode(&plaintext) {
            Ok(decoded) => decoded,
            Err(e) => {
                self.fail(SecureChannelClosed::new(
                    "SECURE_CHANNEL_FAILED",
                    format!("Secure channel input rejected: {e}"),
                ))
                .await;
                return;
            }
        };
        let Some(message) = decoded else { return };
        if let Some(handler) = inner.on_message.clone() {
            drop(inner);
            handler(message);
        } else {
            inner.backlog.push(message);
        }
    }

    async fn on_transport_closed(self: &Arc<Self>, reason: RemoteTransportClosed) {
        let tx = {
            let mut inner = self.inner.lock().await;
            inner.handshake_tx.take()
        };
        if let Some(tx) = tx {
            let _ = tx.send(Err(SecureChannelException::new(
                reason.code.clone(),
                reason.message.clone(),
                reason.retryable,
            )));
        }
        self.fail(SecureChannelClosed {
            code: reason.code,
            message: reason.message,
            retryable: reason.retryable,
        })
        .await;
    }

    async fn fail(&self, reason: SecureChannelClosed) {
        let should_fail = {
            let mut inner = self.inner.lock().await;
            if inner.closed {
                return;
            }
            inner.closed = true;
            inner.closed_reason = Some(reason.clone());
            inner.noise.destroy();
            inner.incoming.reset();
            inner.outgoing.reset();
            inner.on_closed.clone()
        };
        self.transport.close().await;
        if let Some(handler) = should_fail {
            handler(reason);
        }
    }

    /// Closes the channel before notifying receivers, retaining an optional
    /// local protocol failure instead of reporting it as a client shutdown.
    pub async fn close(&self, reason: Option<SecureChannelClosed>) {
        self.fail(
            reason.unwrap_or_else(|| SecureChannelClosed {
                code: "CLIENT_CLOSED".into(),
                message: "The client closed the secure channel.".into(),
                retryable: false,
            }),
        )
        .await;
    }
}

