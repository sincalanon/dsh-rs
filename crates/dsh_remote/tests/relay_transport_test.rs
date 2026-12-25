//! `RelayTransport::connect` against a scripted in-process WebSocket
//! Server: hello → hello.ack → connect.request → connect.accepted.

use dsh_remote::control::{decode_control_frame, encode_control_frame, ControlFrameLimits};
use dsh_remote::relay_transport::RelayTransport;
use dsh_remote::transport::SecureHandshakeTransport;
use dsh_remote::transport::ControlFrame;
use futures_util::{SinkExt, StreamExt};
use serde_json::json;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_tungstenite::accept_async;

async fn scripted_server() -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut ws = accept_async(stream).await.unwrap();
        while let Some(Ok(msg)) = ws.next().await {
            let Ok(text) = msg.into_text() else { break };
            let frame = decode_control_frame(&text, ControlFrameLimits::default()).unwrap();
            match frame.type_.as_str() {
                "hello" => {
                    let ack = ControlFrame::new(
                        "hello.ack",
                        json!({
                            "protocol": 1,
                            "serverVersion": "test-1",
                            "connectionSessionId": "sess-1",
                            "heartbeatIntervalMs": 25000,
                            "maxControlFrameBytes": 65536,
                            "maxRelayFrameBytes": 1048576,
                            "capabilities": ["transport.relay.resume.v1", "transport.relay", "transport.relay.attach", "gateway.discovery.v1"],
                            "webrtcEnabled": false
                        })
                        .as_object()
                        .unwrap()
                        .clone(),
                    );
                    ws.send(tokio_tungstenite::tungstenite::Message::Text(
                        encode_control_frame(&ack, ControlFrameLimits::default())
                            .unwrap()
                            .into(),
                    ))
                    .await
                    .unwrap();
                }
                "connect.request" => {
                    let accepted = ControlFrame::new(
                        "connect.accepted",
                        json!({"connectionId": "conn-42"})
                            .as_object()
                            .unwrap()
                            .clone(),
                    );
                    ws.send(tokio_tungstenite::tungstenite::Message::Text(
                        encode_control_frame(&accepted, ControlFrameLimits::default())
                            .unwrap()
                            .into(),
                    ))
                    .await
                    .unwrap();
                }
                "transport.selected" => break,
                _ => {}
            }
        }
    });
    (format!("ws://{addr}/control"), handle)
}

#[tokio::test]
async fn connect_handshake_completes() {
    let (url, _server) = scripted_server().await;
    let transport = RelayTransport::connect(
        url.parse().unwrap(),
        "client-1".into(),
        "token-1".into(),
        "host-1".into(),
        None,
        Duration::from_secs(5),
        false,
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        transport.connection_info().unwrap().connection_id,
        "conn-42"
    );
    assert!(transport.direct_transports().is_empty());
    transport.close().await;
}

#[tokio::test]
async fn connect_rejected_fails() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut ws = accept_async(stream).await.unwrap();
        while let Some(Ok(msg)) = ws.next().await {
            let Ok(text) = msg.into_text() else { break };
            let frame = decode_control_frame(&text, ControlFrameLimits::default()).unwrap();
            if frame.type_ == "hello" {
                let ack = ControlFrame::new(
                    "hello.ack",
                    json!({
                        "protocol": 1,
                        "serverVersion": "test-1",
                        "connectionSessionId": "sess-1",
                        "heartbeatIntervalMs": 25000,
                        "maxControlFrameBytes": 65536,
                        "maxRelayFrameBytes": 1048576,
                        "capabilities": ["transport.relay"]
                    })
                    .as_object()
                    .unwrap()
                    .clone(),
                );
                ws.send(tokio_tungstenite::tungstenite::Message::Text(
                    encode_control_frame(&ack, ControlFrameLimits::default())
                        .unwrap()
                        .into(),
                ))
                .await
                .unwrap();
            } else if frame.type_ == "connect.request" {
                let rejected = ControlFrame::new(
                    "connect.rejected",
                    json!({"connectionId": "conn-1", "code": "HOST_OFFLINE", "message": "host is offline"})
                        .as_object()
                        .unwrap()
                        .clone(),
                );
                ws.send(tokio_tungstenite::tungstenite::Message::Text(
                    encode_control_frame(&rejected, ControlFrameLimits::default())
                        .unwrap()
                        .into(),
                ))
                .await
                .unwrap();
            }
        }
    });
    let err = RelayTransport::connect(
        format!("ws://{addr}/control").parse().unwrap(),
        "client-1".into(),
        "token-1".into(),
        "host-1".into(),
        None,
        Duration::from_secs(5),
        false,
        None,
    )
    .await
    .err()
    .expect("expected connect failure");
    assert_eq!(err.code, "HOST_OFFLINE");
    server.abort();
}
