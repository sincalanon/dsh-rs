//! `GatewaySession` over a real TCP socket: Noise IK handshake, host
//! answer, ping activation, and a stream round-trip with credit.

use dsh_remote::crypto::*;
use dsh_remote::gateway::*;
use serde_json::json;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

struct HostServer {
    noise: NoiseIkSession,
    writer: tokio::net::tcp::OwnedWriteHalf,
    reader: tokio::net::tcp::OwnedReadHalf,
}

impl HostServer {
    fn new(stream: tokio::net::TcpStream, host_keys: &X25519KeyPair, client_keys: &X25519KeyPair) -> Self {
        let (reader, writer) = stream.into_split();
        HostServer {
            noise: NoiseIkSession::new(
                NoiseRole::Responder,
                &host_keys.private_key_base64url(),
                &host_keys.public_key_base64url(),
                &client_keys.public_key_base64url(),
                b"dsh-go-gateway/1",
                None,
            )
            .unwrap(),
            writer,
            reader,
        }
    }

    async fn read_frame(&mut self) -> Vec<u8> {
        let mut header = [0u8; 2];
        self.reader.read_exact(&mut header).await.unwrap();
        let len = ((header[0] as usize) << 8) | header[1] as usize;
        let mut buf = vec![0u8; len];
        self.reader.read_exact(&mut buf).await.unwrap();
        buf
    }

    async fn write_frame(&mut self, message: &[u8]) {
        let mut out = Vec::with_capacity(message.len() + 2);
        out.push((message.len() >> 8) as u8);
        out.push((message.len() & 0xff) as u8);
        out.extend_from_slice(message);
        self.writer.write_all(&out).await.unwrap();
        self.writer.flush().await.unwrap();
    }

    async fn handshake(&mut self) -> serde_json::Value {
        let first = self.read_frame().await;
        let payload = self.noise.read_handshake(&first).unwrap();
        let request: serde_json::Value = serde_json::from_slice(&payload).unwrap();
        let answer = json!({
            "v": 1,
            "name": "Test Host",
            "id": "host-1",
            "platform": "linux",
            "version": "0.2.3",
            "token": "http-token",
            "caps": ["p2p"],
        });
        let reply = self
            .noise
            .write_handshake(&serde_json::to_vec(&answer).unwrap())
            .unwrap();
        self.write_frame(&reply).await;
        request
    }

    async fn serve(mut self) {
        // Read the activating ping, answer pong, then echo one stream.
        loop {
            let frame = self.read_frame().await;
            let plain = self.noise.decrypt(&frame).unwrap();
            match plain[0] {
                5 => {
                    // ping -> pong
                    let mut pong = vec![6u8];
                    pong.extend_from_slice(&plain[1..5]);
                    let ciphertext = self.noise.encrypt(&pong).unwrap();
                    self.write_frame(&ciphertext).await;
                }
                0 => {
                    // open: send one data chunk, then end
                    let id = u32::from_be_bytes([plain[1], plain[2], plain[3], plain[4]]);
                    let mut data = vec![1u8];
                    data.extend_from_slice(&id.to_be_bytes());
                    data.extend_from_slice(b"hello from host");
                    let ciphertext = self.noise.encrypt(&data).unwrap();
                    self.write_frame(&ciphertext).await;
                    let mut end = vec![2u8];
                    end.extend_from_slice(&id.to_be_bytes());
                    let ciphertext = self.noise.encrypt(&end).unwrap();
                    self.write_frame(&ciphertext).await;
                }
                _ => {}
            }
        }
    }
}

#[tokio::test]
async fn gateway_session_handshake_and_stream() {
    let client_keys = X25519KeyPair::generate();
    let host_keys = X25519KeyPair::generate();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let host_keys_clone = host_keys.clone();
    let client_keys_clone = client_keys.clone();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut host = HostServer::new(stream, &host_keys_clone, &client_keys_clone);
        let request = host.handshake().await;
        assert_eq!(request["name"], "Test Client");
        host.serve().await;
    });

    let identity = GatewayIdentity {
        private_key: client_keys.private_key_base64url(),
        public_key: client_keys.public_key_base64url(),
    };
    let session = GatewaySession::connect(
        SocketGatewayChannel::connect("127.0.0.1", addr.port(), Duration::from_secs(3))
            .await
            .unwrap(),
        &identity,
        &host_keys.public_key_base64url(),
        "Test Client",
        "android",
        None,
        &[],
        GatewayTimings::default(),
        None,
    )
    .await
    .unwrap();
    assert_eq!(session.host.name, "Test Host");
    assert_eq!(session.host.token, "http-token");
    assert!(session.host.supports_p2p());

    let stream = session.open("dsh").unwrap();
    let mut data = stream.take_data().unwrap();
    let chunk = tokio::time::timeout(Duration::from_secs(2), data.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(chunk, b"hello from host");
    stream.write(b"ping").await.unwrap();
    session.close().await;
    server.abort();
}

#[tokio::test]
async fn wrong_host_key_fails_handshake() {
    let client_keys = X25519KeyPair::generate();
    let host_keys = X25519KeyPair::generate();
    let rogue_keys = X25519KeyPair::generate();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let host_keys_clone = host_keys.clone();
    let client_keys_clone = client_keys.clone();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut host = HostServer::new(stream, &host_keys_clone, &client_keys_clone);
        let _ = host.handshake().await;
        host.serve().await;
    });

    let identity = GatewayIdentity {
        private_key: client_keys.private_key_base64url(),
        public_key: client_keys.public_key_base64url(),
    };
    let err = GatewaySession::connect(
        SocketGatewayChannel::connect("127.0.0.1", addr.port(), Duration::from_secs(3))
            .await
            .unwrap(),
        &identity,
        &rogue_keys.public_key_base64url(),
        "Test Client",
        "android",
        None,
        &[],
        GatewayTimings::default(),
        None,
    )
    .await
    .err()
    .expect("expected handshake failure");
    assert_eq!(err.code, "closed");
    server.abort();
}
