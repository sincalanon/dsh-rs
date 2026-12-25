//! SecureChannel end-to-end over an in-memory transport pair: one end runs
//! the client initiator, the other a Host responder Noise session.

use async_trait::async_trait;
use dsh_remote::crypto::*;
use dsh_remote::secure_channel::SecureChannel;
use dsh_remote::transport::*;
use std::sync::{Arc, Mutex};
use std::time::Duration;

struct MemoryTransport {
    info: RemoteConnectionInfo,
    peer: Mutex<Option<Arc<MemoryTransport>>>,
    handlers: Mutex<Option<Handlers>>,
    closed: std::sync::atomic::AtomicBool,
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
            closed: std::sync::atomic::AtomicBool::new(false),
        });
        let host = Arc::new(MemoryTransport {
            info: RemoteConnectionInfo {
                connection_id: connection_id.into(),
                local_device_id: host_id.into(),
                remote_device_id: client_id.into(),
            },
            peer: Mutex::new(None),
            handlers: Mutex::new(None),
            closed: std::sync::atomic::AtomicBool::new(false),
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

    async fn close(&self) {
        self.closed.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

struct HostResponder {
    noise: Mutex<Option<NoiseIkSession>>,
    received: Mutex<Vec<Vec<u8>>>,
    transport: Arc<MemoryTransport>,
}

impl HostResponder {
    fn new(transport: Arc<MemoryTransport>) -> Self {
        HostResponder {
            noise: Mutex::new(None),
            received: Mutex::new(Vec::new()),
            transport,
        }
    }

    fn serve(self: Arc<Self>) {
        let this_data = self.clone();
        let this_handshake = self.clone();
        self.transport.listen(
            Arc::new(move |ciphertext, counter| {
                let this = this_data.clone();
                tokio::spawn(async move {
                    let mut noise = this.noise.lock().unwrap();
                    if let Some(noise) = noise.as_mut() {
                        if let Some(counter) = counter {
                            assert_eq!(counter, noise.receiving_counter());
                        }
                        if let Ok(plaintext) = noise.decrypt(&ciphertext) {
                            this.received.lock().unwrap().push(plaintext);
                        }
                    }
                });
            }),
            Arc::new(move |step, data| {
                let this = this_handshake.clone();
                tokio::spawn(async move {
                    let mut noise = this.noise.lock().unwrap();
                    if let Some(noise) = noise.as_mut() {
                        if step == 1 && noise.read_handshake(&data).is_ok() {
                            let reply = noise.write_handshake(&[]).unwrap();
                            let transport = this.transport.clone();
                            tokio::spawn(async move {
                                let _ = transport.send_handshake(2, &reply).await;
                            });
                        }
                    }
                });
            }),
            Arc::new(|_| {}),
        );
    }
}

#[tokio::test]
async fn handshake_and_bidirectional_messages() {
    let client_keys = X25519KeyPair::generate();
    let host_keys = X25519KeyPair::generate();
    let (client_transport, host_transport) = MemoryTransport::pair("conn-1", "client-1", "host-1");

    let prologue = create_noise_prologue("conn-1", "host-1", "client-1").unwrap();
    let responder = Arc::new(HostResponder::new(host_transport));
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
        *responder.noise.lock().unwrap() = Some(noise);
    }
    responder.clone().serve();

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
    .unwrap();

    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    channel
        .listen(
            Arc::new(move |message| {
                let _ = tx.send(message);
            }),
            Arc::new(|_| {}),
        )
        .await;

    channel.send(b"hello host".to_vec(), None).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(responder.received.lock().unwrap().as_slice(), &[b"hello host".to_vec()]);

    // Host replies over the same Noise session.
    let (counter, ciphertext) = {
        let mut noise = responder.noise.lock().unwrap();
        let counter = noise.as_ref().unwrap().sending_counter();
        let ciphertext = noise.as_mut().unwrap().encrypt(b"hello client").unwrap();
        (counter, ciphertext)
    };
    responder.transport.send(&ciphertext, counter).await.unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(1), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply, b"hello client");

    channel.close(None).await;
}

#[tokio::test]
async fn wrong_pinned_host_key_fails() {
    let client_keys = X25519KeyPair::generate();
    let host_keys = X25519KeyPair::generate();
    let rogue_keys = X25519KeyPair::generate();
    let (client_transport, host_transport) = MemoryTransport::pair("conn-2", "client-1", "host-1");
    let prologue = create_noise_prologue("conn-2", "host-1", "client-1").unwrap();
    let responder = Arc::new(HostResponder::new(host_transport));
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
        *responder.noise.lock().unwrap() = Some(noise);
    }
    responder.clone().serve();

    let err = SecureChannel::establish(
        client_transport,
        "client-1",
        &client_keys.private_key_base64url(),
        &client_keys.public_key_base64url(),
        "host-1",
        &rogue_keys.public_key_base64url(),
        Duration::from_secs(2),
    )
    .await
    .err()
    .expect("expected establishment failure");
    // The Host cannot decrypt message 1 (client encrypted to a rogue pinned
    // key), so it never replies; the client surfaces a generic handshake
    // failure. The PEER_IDENTITY_MISMATCH check itself is covered by the
    // Noise golden tests.
    assert_eq!(err.code, "SECURE_CHANNEL_FAILED");
}
