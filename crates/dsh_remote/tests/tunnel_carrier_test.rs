//! `RemoteTunnelCarrier` end-to-end over an in-memory Noise pair: unary
//! calls map to `harness.remote.call`, logical streams map to
//! `harness.remote.stream.*`, and non-allowlisted endpoints are refused
//! locally.

use async_trait::async_trait;
use dsh_core::carrier::Carrier;
use dsh_core::rpc::RpcResult;
use dsh_remote::crypto::*;
use dsh_remote::protocol::{uuid_v7, RemoteMessage};
use dsh_remote::rpc_client::RemoteRpcClient;
use dsh_remote::secure_channel::SecureChannel;
use dsh_remote::transport::*;
use dsh_remote::tunnel_carrier::*;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use std::time::Duration;

struct MemoryTransport {
    info: RemoteConnectionInfo,
    peer: Mutex<Option<Arc<MemoryTransport>>>,
    handlers: Mutex<Option<Handlers>>,
}

struct Handlers {
    on_data: Arc<dyn Fn(Vec<u8>, Option<u64>) + Send + Sync>,
    on_handshake: Arc<dyn Fn(u32, Vec<u8>) + Send + Sync>,
    #[allow(dead_code)]
    on_closed: Arc<dyn Fn(RemoteTransportClosed) + Send + Sync>,
}

impl MemoryTransport {
    fn pair(connection_id: &str, client_id: &str, host_id: &str) -> (Arc<Self>, Arc<Self>) {
        let client = Arc::new(MemoryTransport {
            info: RemoteConnectionInfo {
                connection_id: connection_id.into(),
                local_device_id: client_id.into(),
                remote_device_id: host_id.into(),
            },
            peer: Mutex::new(None),
            handlers: Mutex::new(None),
        });
        let host = Arc::new(MemoryTransport {
            info: RemoteConnectionInfo {
                connection_id: connection_id.into(),
                local_device_id: host_id.into(),
                remote_device_id: client_id.into(),
            },
            peer: Mutex::new(None),
            handlers: Mutex::new(None),
        });
        *client.peer.lock().unwrap() = Some(host.clone());
        *host.peer.lock().unwrap() = Some(client.clone());
        (client, host)
    }
}

#[async_trait]
impl SecureHandshakeTransport for MemoryTransport {
    fn mode(&self) -> RemoteTransportMode {
        RemoteTransportMode::Relay
    }

    fn info(&self) -> Arc<RemoteConnectionInfo> {
        Arc::new(self.info.clone())
    }

    fn listen(
        &self,
        on_data: Arc<dyn Fn(Vec<u8>, Option<u64>) + Send + Sync>,
        on_handshake: Arc<dyn Fn(u32, Vec<u8>) + Send + Sync>,
        #[allow(dead_code)]
    on_closed: Arc<dyn Fn(RemoteTransportClosed) + Send + Sync>,
    ) {
        *self.handlers.lock().unwrap() = Some(Handlers {
            on_data,
            on_handshake,
            on_closed,
        });
    }

    async fn send_handshake(&self, step: u32, data: &[u8]) -> TransportResult<()> {
        let peer = self.peer.lock().unwrap().clone().unwrap();
        let handlers = peer.handlers.lock().unwrap();
        if let Some(handlers) = handlers.as_ref() {
            (handlers.on_handshake)(step, data.to_vec());
        }
        Ok(())
    }

    async fn send(&self, ciphertext: &[u8], counter: u64) -> TransportResult<()> {
        let peer = self.peer.lock().unwrap().clone().unwrap();
        let handlers = peer.handlers.lock().unwrap();
        if let Some(handlers) = handlers.as_ref() {
            (handlers.on_data)(ciphertext.to_vec(), Some(counter));
        }
        Ok(())
    }

    async fn close(&self) {}
}

/// Host-side responder: completes the Noise handshake, then answers
/// `harness.remote.call` with `{ok: true, value: {echo: endpoint}}` and
/// streams `harness.remote.frame` events for opened streams.
struct HostResponder {
    noise: Mutex<Option<NoiseIkSession>>,
    transport: Arc<MemoryTransport>,
}

impl HostResponder {
    fn new(transport: Arc<MemoryTransport>) -> Arc<Self> {
        Arc::new(HostResponder {
            noise: Mutex::new(None),
            transport,
        })
    }

    fn serve(self: &Arc<Self>) {
        let this_data = self.clone();
        let this_handshake = self.clone();
        self.transport.listen(
            Arc::new(move |ciphertext, _counter| {
                let this = this_data.clone();
                tokio::spawn(async move {
                    this.on_data(ciphertext).await;
                });
            }),
            Arc::new(move |step, data| {
                let this = this_handshake.clone();
                tokio::spawn(async move {
                    let mut noise = this.noise.lock().unwrap();
                    if step == 1 && noise.as_mut().unwrap().read_handshake(&data).is_ok() {
                        let reply = noise.as_mut().unwrap().write_handshake(&[]).unwrap();
                        let transport = this.transport.clone();
                        tokio::spawn(async move {
                            let _ = transport.send_handshake(2, &reply).await;
                        });
                    }
                });
            }),
            Arc::new(|_| {}),
        );
    }

    async fn on_data(&self, ciphertext: Vec<u8>) {
        let plaintext = {
            let mut noise = self.noise.lock().unwrap();
            noise.as_mut().unwrap().decrypt(&ciphertext).unwrap()
        };
        let message = RemoteMessage::decode(&plaintext).unwrap();
        let payload = message.payload.clone();
        if message.type_ == "rpc.request" {
                let method = payload["method"].as_str().unwrap().to_string();
                let params = payload["params"].clone();
                let response = match method.as_str() {
                    "harness.remote.call" => {
                        let endpoint = params["endpoint"].as_str().unwrap().to_string();
                        let value = json!({"endpoint": endpoint});
                        json!({
                            "requestId": message.id,
                            "result": {"ok": true, "value": value}
                        })
                    }
                    "harness.remote.stream.open" => {
                        let stream_id = params["streamId"].as_str().unwrap().to_string();
                        // Emit one frame, then close the stream.
                        self.send_event(
                            "harness.remote.frame",
                            json!({
                                "streamId": stream_id,
                                "hasValue": true,
                                "value": {"type": "snapshot", "cursor": 0}
                            }),
                        )
                        .await;
                        self.send_event(
                            "harness.remote.stream.closed",
                            json!({"streamId": stream_id, "reason": "completed"}),
                        )
                        .await;
                        json!({"requestId": message.id, "result": null})
                    }
                    _ => json!({"requestId": message.id, "result": null}),
                };
                let reply = RemoteMessage {
                    id: uuid_v7(),
                    type_: "rpc.response".into(),
                    timestamp: 1_700_000_000_000,
                    payload: response,
                };
                self.send_message(&reply).await;
        }
    }

    async fn send_message(&self, message: &RemoteMessage) {
        let encoded = message.encode().unwrap();
        let (counter, ciphertext) = {
            let mut noise = self.noise.lock().unwrap();
            let counter = noise.as_ref().unwrap().sending_counter();
            let ciphertext = noise.as_mut().unwrap().encrypt(&encoded).unwrap();
            (counter, ciphertext)
        };
        self.transport.send(&ciphertext, counter).await.unwrap();
    }

    async fn send_event(&self, event: &str, data: Value) {
        let message = RemoteMessage::new(
            "event",
            json!({"event": event, "data": data}),
        );
        self.send_message(&message).await;
    }
}

async fn setup() -> (Arc<RemoteTunnelCarrier>, Arc<HostResponder>) {
    let client_keys = X25519KeyPair::generate();
    let host_keys = X25519KeyPair::generate();
    let (client_transport, host_transport) = MemoryTransport::pair("conn-1", "client-1", "host-1");
    let prologue = create_noise_prologue("conn-1", "host-1", "client-1").unwrap();
    let host = HostResponder::new(host_transport);
    {
        let noise = NoiseIkSession::new(
            NoiseRole::Responder,
            &host_keys.private_key_base64url(),
            &host_keys.public_key_base64url(),
            &client_keys.public_key_base64url(),
            &prologue,
            None,
        )
        .unwrap();
        *host.noise.lock().unwrap() = Some(noise);
    }
    host.serve();

    let carrier = RemoteTunnelCarrier::new(
        "host-1".into(),
        Arc::new(move |_previous| {
            let client_transport = client_transport.clone();
            let client_keys = client_keys.clone();
            let host_keys = host_keys.clone();
            Box::pin(async move {
                let channel = SecureChannel::establish(
                    client_transport,
                    "client-1",
                    &client_keys.private_key_base64url(),
                    &client_keys.public_key_base64url(),
                    "host-1",
                    &host_keys.public_key_base64url(),
                    Duration::from_secs(5),
                )
                .await
                .map_err(|e| RemoteConnectException {
                    failure: Box::new(RemoteFailure::new(e.code, e.message, e.retryable)),
                })?;
                let rpc = RemoteRpcClient::new(channel, Duration::from_secs(5));
                Ok(Arc::new(RemoteHostSession::new(
                    rpc,
                    vec![
                        "harness.remote.v3".into(),
                        "harness.remote.transfer.v1".into(),
                        "harness.remote.stream.transfer.v1".into(),
                    ],
                    Some("0.2.3".into()),
                    true,
                    None,
                    "relay".into(),
                )))
            })
        }),
        Duration::from_secs(5),
        Duration::from_secs(5),
        Duration::from_secs(60),
        Duration::from_secs(10),
    );
    (carrier, host)
}

#[tokio::test]
async fn unary_call_maps_to_harness_remote_call() {
    let (carrier, _host) = setup().await;
    let result = carrier
        .call(
            "session/list",
            json!({"_request": {}}).as_object().unwrap().clone(),
            None,
        )
        .await
        .unwrap();
    match result {
        RpcResult::Ok(Some(value)) => assert_eq!(value["endpoint"], "session/list"),
        other => panic!("expected Ok, got {other:?}"),
    }
    carrier.close().await;
}

#[tokio::test]
async fn non_allowlisted_endpoint_refused_locally() {
    let (carrier, _host) = setup().await;
    let result = carrier
        .call("not/a/real-endpoint", serde_json::Map::new(), None)
        .await
        .unwrap();
    match result {
        RpcResult::Err(e) => assert_eq!(e.code, "METHOD_NOT_ALLOWED"),
        other => panic!("expected RpcError, got {other:?}"),
    }
    carrier.close().await;
}

#[tokio::test]
async fn stream_open_emits_item_then_end() {
    let (carrier, _host) = setup().await;
    let link = carrier.open_link(&Default::default()).await.unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Value>();
    let tx = Arc::new(tx);
    link.start(
        {
            let tx = tx.clone();
            Arc::new(move |frame| {
                let _ = tx.send(frame);
            })
        },
        Arc::new(|_, _| {}),
    );
    link.open("stream-1", "session/follow", &json!({"request": {}}));
    let first = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first["type"], "item");
    assert_eq!(first["streamId"], "stream-1");
    assert_eq!(first["value"]["type"], "snapshot");
    let second = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(second["type"], "end");
    link.close(1000, "test done").await;
}
