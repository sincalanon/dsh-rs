//! Protocol parity with Dart `protocol/messages.dart`: RemoteMessage
//! envelope validation, DSHF fragmentation, binary workspace chunks.

use dsh_remote::protocol::*;

#[test]
fn message_roundtrip() {
    let message = RemoteMessage::rpc_request("session/list", serde_json::json!({"_request": {}}));
    let encoded = message.encode().unwrap();
    let decoded = RemoteMessage::decode(&encoded).unwrap();
    assert_eq!(decoded.type_, "rpc.request");
    assert_eq!(decoded.payload["method"], "session/list");
}

#[test]
fn decode_rejects_bad_version_and_type() {
    let bad_version = serde_json::json!({"v": 2, "id": "x", "type": "event", "timestamp": 1, "payload": null});
    assert!(RemoteMessage::decode(serde_json::to_string(&bad_version).unwrap().as_bytes()).is_err());
    let bad_type = serde_json::json!({"v": 1, "id": "x", "type": "nope", "timestamp": 1, "payload": null});
    assert!(RemoteMessage::decode(serde_json::to_string(&bad_type).unwrap().as_bytes()).is_err());
    let bad_ts = serde_json::json!({"v": 1, "id": "x", "type": "event", "timestamp": 0, "payload": null});
    assert!(RemoteMessage::decode(serde_json::to_string(&bad_ts).unwrap().as_bytes()).is_err());
}

#[test]
fn decode_rejects_duplicate_keys() {
    let text = r#"{"v":1,"v":1,"id":"x","type":"event","timestamp":1,"payload":null}"#;
    assert!(RemoteMessage::decode(text.as_bytes()).is_err());
    // Escaped duplicate: "v" and "\u0076" are the same key.
    let text = r#"{"v":1,"\u0076":1,"id":"x","type":"event","timestamp":1,"payload":null}"#;
    assert!(RemoteMessage::decode(text.as_bytes()).is_err());
}

#[test]
fn fragment_roundtrip_large_message() {
    let mut codec = SecureMessageCodec::new();
    let data: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
    let frames = codec.encode(&data).unwrap();
    assert_eq!(frames.len(), 3); // 48 KiB chunks
    let mut decoder = SecureMessageCodec::new();
    let mut assembled = None;
    for frame in &frames {
        let out = decoder.decode(frame).unwrap();
        if let Some(full) = out {
            assembled = Some(full);
        }
    }
    assert_eq!(assembled.unwrap(), data);
}

#[test]
fn small_message_passes_through_unfragmented() {
    let mut codec = SecureMessageCodec::new();
    let frames = codec.encode(b"hello").unwrap();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0], b"hello");
    assert_eq!(codec.decode(b"hello").unwrap().unwrap(), b"hello");
}

#[test]
fn fragment_gap_is_rejected() {
    let mut encoder = SecureMessageCodec::new();
    let data = vec![7u8; 100_000];
    let frames = encoder.encode(&data).unwrap();
    let mut decoder = SecureMessageCodec::new();
    assert!(decoder.decode(&frames[0]).unwrap().is_none());
    // Skip frame 1, feed frame 2: index 2 != expected 1.
    assert!(decoder.decode(&frames[2]).is_err());
}

#[test]
fn oversize_message_rejected() {
    let mut codec = SecureMessageCodec::new();
    let data = vec![0u8; MAX_SECURE_MESSAGE_BYTES + 1];
    assert!(codec.encode(&data).is_err());
}

#[test]
fn binary_workspace_chunk_roundtrip() {
    let mut message = RemoteMessage::new(
        "rpc.response",
        serde_json::json!({
            "result": {"kind": "workspace.binary.chunk", "offset": 0, "data": ""}
        }),
    );
    message.id = "bin-1".into();
    message.timestamp = 1_700_000_000_000;
    let data: Vec<u8> = (0..1024u32).map(|i| (i % 256) as u8).collect();
    let encoded = message.encode_with_data(&data).unwrap();
    assert_eq!(&encoded[..8], b"DSHRD\x01\x00\x00");
    let decoded = RemoteMessage::decode(&encoded).unwrap();
    assert_eq!(decoded.decode_binary_data().unwrap(), data);
}

#[test]
fn rpc_error_payload_parses() {
    let parsed = RpcErrorPayload::parse(&serde_json::json!({
        "requestId": "r1", "code": "session/not-found", "message": "gone", "retryable": true
    }))
    .unwrap();
    assert_eq!(parsed.code, "session/not-found");
    assert_eq!(parsed.retryable, Some(true));
    assert!(RpcErrorPayload::parse(&serde_json::json!({"requestId": ""})).is_err());
}

#[test]
fn uuid_v7_shape() {
    let id = uuid_v7();
    assert_eq!(id.len(), 36);
    assert_eq!(&id[14..15], "7");
    assert!(matches!(&id[19..20], "8" | "9" | "a" | "b"));
}
