//! Zero-knowledge WebSocket relay transport (`dsh-go-relay/1`) for the
//! desktop gateway: normalizes relay URLs, performs the dial handshake,
//! and exposes the paired binary stream as a [`GatewayByteChannel`] for
//! Noise IK and stream multiplexing above it. Ported from
//! `packages/dsh_remote`'s `gateway/relay_channel.dart`.

use crate::crypto::from_base64url;
use crate::gateway::{
    parse_gateway_ice_servers, GatewayByteChannel, GatewayException, GatewayResult, RemoteIceServer,
};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;
use url::Url;

/// Relay routing identifier for `publicKey`: unpadded base64url of SHA-256
/// over the 32-byte raw X25519 public key (43 URL-safe characters).
///
/// Distinct from `gateway_key_hash` (16 hex digits used for UDP LAN discovery).
pub fn gateway_relay_key_hash(public_key: &str) -> GatewayResult<String> {
    use sha2::{Digest, Sha256};
    let raw = from_base64url(public_key)
        .map_err(|_| GatewayException::new("unreachable", "publicKey must be valid base64url"))?;
    if raw.len() != 32 {
        return Err(GatewayException::new(
            "unreachable",
            "publicKey must decode to 32 bytes",
        ));
    }
    Ok(crate::crypto::base64url_encode(&Sha256::digest(&raw)))
}

/// Normalizes a gateway relay URL to canonical `http(s)://...` without
/// trailing slash, preserving an optional subpath (e.g.
/// `https://example.com/relay`).
///
/// Accepts `https://` and `wss://` for any host; `http://` and `ws://` are
/// permitted only for loopback and private-network hosts.
pub fn normalize_gateway_relay_url(input: &str) -> GatewayResult<String> {
    let text = input.trim();
    if text.is_empty() || text.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(GatewayException::new(
            "unreachable",
            "relayUrl is empty or contains control characters",
        ));
    }
    let uri = Url::parse(text)
        .map_err(|_| GatewayException::new("unreachable", "relayUrl is not a valid URL"))?;
    if uri.host_str().is_none_or(str::is_empty) || !uri.username().is_empty() {
        return Err(GatewayException::new(
            "unreachable",
            "relayUrl is not a valid URL",
        ));
    }
    if uri.query().is_some() || uri.fragment().is_some() {
        return Err(GatewayException::new(
            "unreachable",
            "relayUrl must not include userInfo, query or fragment",
        ));
    }
    if let Some(port) = uri.port() {
        if port == 0 {
            return Err(GatewayException::new("unreachable", "relayUrl has an invalid port"));
        }
    }
    let scheme = match uri.scheme() {
        "https" | "wss" => "https",
        "http" | "ws" => {
            if !is_private_host(uri.host_str().unwrap_or("")) {
                return Err(GatewayException::new(
                    "unreachable",
                    "relayUrl must use HTTPS/WSS (HTTP/WS only for local/private hosts)",
                ));
            }
            "http"
        }
        other => {
            return Err(GatewayException::new(
                "unreachable",
                format!("relayUrl has unsupported scheme \"{other}\""),
            ))
        }
    };
    let mut path = uri.path().to_string();
    while path.ends_with('/') {
        path.pop();
    }
    let default_port = if scheme == "https" { 443 } else { 80 };
    let mut out = Url::parse(&format!(
        "{scheme}://{}{}",
        uri.host_str().unwrap_or(""),
        if uri.port() == Some(default_port) || uri.port().is_none() {
            String::new()
        } else {
            format!(":{}", uri.port().unwrap())
        }
    ))
    .map_err(|_| GatewayException::new("unreachable", "relayUrl is not a valid URL"))?;
    out.set_path(&path);
    Ok(out.to_string())
}

fn is_private_host(host: &str) -> bool {
    let literal = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = literal.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => {
                v4.is_loopback()
                    || v4.is_private()
                    || v4.is_link_local()
                    || (v4.octets()[0] == 100 && (64..=127).contains(&v4.octets()[1]))
            }
            std::net::IpAddr::V6(v6) => {
                v6.is_loopback() || (v6.octets()[0] & 0xfe) == 0xfc || (v6.octets()[0] == 0xfe && (v6.octets()[1] & 0xc0) == 0x80)
            }
        };
    }
    let lower = host.to_ascii_lowercase();
    lower == "localhost"
        || lower.ends_with(".local")
        || lower.ends_with(".test")
        || lower.ends_with(".localhost")
}

fn relay_dial_uri(canonical: &str, key_hash: &str) -> GatewayResult<Url> {
    let base = Url::parse(canonical)
        .map_err(|_| GatewayException::new("unreachable", "relayUrl is not a valid URL"))?;
    let mut uri = base.clone();
    uri.set_scheme(if base.scheme() == "https" { "wss" } else { "ws" })
        .map_err(|_| GatewayException::new("unreachable", "relayUrl is not a valid URL"))?;
    let path = format!("{}/v1/dial", base.path().trim_end_matches('/'));
    uri.set_path(&path);
    uri.set_query(Some(&format!("id={key_hash}")));
    Ok(uri)
}

/// Isolate untrusted blind-relay errors so a relay can never spoof
/// authenticated Host refusal codes (`unknown`, `expired`, `version`) before
/// the Noise handshake finishes.
fn map_relay_error_code(code: Option<&str>) -> &'static str {
    match code {
        Some("host-offline" | "offline" | "unreachable" | "timeout") | None | Some("") => "unreachable",
        Some("unauthorized" | "relay-auth") => "relay-auth",
        Some("busy" | "rate-limit") => "busy",
        Some("bad-request") => "relay-error",
        Some(_) => "relay-error",
    }
}

/// Paired binary WebSocket stream for `dsh-go-relay/1` after receiving `ready`.
pub struct RelayGatewayChannel {
    sender: mpsc::UnboundedSender<Message>,
    inbound: Mutex<Option<mpsc::UnboundedReceiver<Vec<u8>>>>,
    pub stream_id: String,
    pub ice_servers: Vec<RemoteIceServer>,
    closed: AtomicBool,
}

impl RelayGatewayChannel {
    const MAX_WRITE_CHUNK: usize = 64 << 10;

    fn new(
        sender: mpsc::UnboundedSender<Message>,
        inbound: mpsc::UnboundedReceiver<Vec<u8>>,
        stream_id: String,
        ice_servers: Vec<RemoteIceServer>,
    ) -> Arc<Self> {
        Arc::new(RelayGatewayChannel {
            sender,
            inbound: Mutex::new(Some(inbound)),
            stream_id,
            ice_servers,
            closed: AtomicBool::new(false),
        })
    }
}

#[async_trait::async_trait]
impl GatewayByteChannel for RelayGatewayChannel {
    fn input(&self) -> mpsc::UnboundedReceiver<Vec<u8>> {
        self.inbound
            .lock()
            .unwrap()
            .take()
            .expect("RelayGatewayChannel input already taken")
    }

    fn write(&self, bytes: &[u8]) {
        if self.closed.load(Ordering::SeqCst) || bytes.is_empty() {
            return;
        }
        if bytes.len() <= Self::MAX_WRITE_CHUNK {
            let _ = self.sender.send(Message::Binary(bytes.to_vec().into()));
            return;
        }
        for chunk in bytes.chunks(Self::MAX_WRITE_CHUNK) {
            let _ = self.sender.send(Message::Binary(chunk.to_vec().into()));
        }
    }

    async fn close(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        let _ = self.sender.send(Message::Close(None));
    }

    fn destroy(&self) {
        self.closed.store(true, Ordering::SeqCst);
        let _ = self.sender.send(Message::Close(None));
    }
}

/// Connects to `relay_url`, runs the `dsh-go-relay/1` dial handshake for
/// `host_key`, and returns a [`RelayGatewayChannel`] ready for binary
/// pass-through.
pub async fn connect_relay_gateway_channel(
    relay_url: &str,
    host_key: &str,
    auth: Option<&str>,
    timeout: Duration,
) -> GatewayResult<Arc<RelayGatewayChannel>> {
    let canonical = normalize_gateway_relay_url(relay_url)?;
    let key_hash = gateway_relay_key_hash(host_key)?;
    let dial_uri = relay_dial_uri(&canonical, &key_hash)?;
    let (mut stream, _) = tokio::time::timeout(timeout, tokio_tungstenite::connect_async(dial_uri.as_str()))
        .await
        .map_err(|_| GatewayException::new("unreachable", "relay connect timed out"))?
        .map_err(|e| GatewayException::new("unreachable", format!("relay handshake failed: {e}")))?;
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Message>();
    let (in_tx, in_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<Result<ReadyInfo, GatewayException>>();
    let ready_tx = Arc::new(tokio::sync::Mutex::new(Some(ready_tx)));
    let is_ready = Arc::new(AtomicBool::new(false));
    let is_ready_clone = is_ready.clone();
    let ready_tx = ready_tx.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                outgoing = out_rx.recv() => {
                    match outgoing {
                        Some(Message::Close(_)) => {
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
                        Some(Ok(Message::Binary(data))) => {
                            if is_ready_clone.load(Ordering::SeqCst) {
                                let _ = in_tx.send(data.to_vec());
                            }
                        }
                        Some(Ok(Message::Text(text))) => {
                            if is_ready_clone.load(Ordering::SeqCst) {
                                // Ignore unexpected text frames after switching
                                // to binary pass-through mode.
                                continue;
                            }
                            let frame: Value = match serde_json::from_str(&text) {
                                Ok(frame) => frame,
                                Err(_) => {
                                    if let Some(tx) = ready_tx.lock().await.take() {
                                        let _ = tx.send(Err(GatewayException::new(
                                            "unreachable",
                                            "invalid JSON from relay",
                                        )));
                                    }
                                    break;
                                }
                            };
                            match frame.get("type").and_then(Value::as_str) {
                                Some("ready") => {
                                    let Some(stream_id) = frame
                                        .get("streamId")
                                        .and_then(Value::as_str)
                                        .filter(|s| !s.is_empty())
                                    else {
                                        if let Some(tx) = ready_tx.lock().await.take() {
                                            let _ = tx.send(Err(GatewayException::new(
                                                "unreachable",
                                                "missing streamId in relay ready frame",
                                            )));
                                        }
                                        break;
                                    };
                                    let ice_servers = parse_gateway_ice_servers(
                                        frame.get("iceServers").unwrap_or(&Value::Null),
                                    );
                                    is_ready_clone.store(true, Ordering::SeqCst);
                                    if let Some(tx) = ready_tx.lock().await.take() {
                                        let _ = tx.send(Ok(ReadyInfo {
                                            stream_id: stream_id.to_string(),
                                            ice_servers,
                                        }));
                                    }
                                }
                                Some("error") => {
                                    let raw_code = frame.get("code").and_then(Value::as_str);
                                    let message = frame
                                        .get("message")
                                        .and_then(Value::as_str)
                                        .unwrap_or(raw_code.unwrap_or(""))
                                        .to_string();
                                    if let Some(tx) = ready_tx.lock().await.take() {
                                        let _ = tx.send(Err(GatewayException::new(
                                            map_relay_error_code(raw_code),
                                            message,
                                        )));
                                    }
                                    break;
                                }
                                other => {
                                    if let Some(tx) = ready_tx.lock().await.take() {
                                        let _ = tx.send(Err(GatewayException::new(
                                            "unreachable",
                                            format!("unexpected relay frame {:?}", other),
                                        )));
                                    }
                                    break;
                                }
                            }
                        }
                        Some(Ok(Message::Close(_))) | None => break,
                        Some(Ok(_)) => {}
                        Some(Err(_)) => break,
                    }
                }
            }
        }
        let _ = stream.close(None).await;
    });
    let dial = json!({
        "type": "dial",
        "v": 1,
        "target": key_hash,
    });
    let mut dial_map = dial.as_object().unwrap().clone();
    if let Some(auth) = auth.filter(|a| !a.is_empty()) {
        dial_map.insert("auth".into(), Value::String(auth.into()));
    }
    let _ = out_tx.send(Message::Text(serde_json::to_string(&Value::Object(dial_map)).unwrap().into()));
    let info = match tokio::time::timeout(timeout, ready_rx).await {
        Ok(Ok(Ok(info))) => info,
        Ok(Ok(Err(e))) => return Err(e),
        _ => {
            return Err(GatewayException::new("unreachable", "relay dial timed out"));
        }
    };
    Ok(RelayGatewayChannel::new(
        out_tx,
        in_rx,
        info.stream_id,
        info.ice_servers,
    ))
}

struct ReadyInfo {
    stream_id: String,
    ice_servers: Vec<RemoteIceServer>,
}
