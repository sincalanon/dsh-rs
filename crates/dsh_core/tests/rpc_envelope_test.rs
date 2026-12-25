//! RPC envelope parity with Dart `rpc_envelope.dart` and `rpc.dart`.

use dsh_core::error::DshError;
use dsh_core::rpc::{check_remote_endpoint, http_rpc_status_message, read_rpc_envelope, RpcResult};
use serde_json::json;

fn envelope(value: serde_json::Value) -> serde_json::Map<String, serde_json::Value> {
    let mut map = serde_json::Map::new();
    map.insert("type".into(), json!("server-response"));
    map.insert("rpcId".into(), json!("rpc-1"));
    map.insert("result".into(), value);
    map
}

#[test]
fn ok_result_returns_value() {
    let result = read_rpc_envelope(
        Some(&envelope(json!({"ok": true, "value": {"id": "s1"}}))),
        "rpc-1",
        "session/list",
    )
    .unwrap();
    assert_eq!(result, RpcResult::Ok(Some(json!({"id": "s1"}))));
}

#[test]
fn ok_result_without_value_is_none() {
    let result = read_rpc_envelope(Some(&envelope(json!({"ok": true}))), "rpc-1", "session/close")
        .unwrap();
    assert_eq!(result, RpcResult::Ok(None));
}

#[test]
fn rpc_id_mismatch_is_protocol_error() {
    let err = read_rpc_envelope(Some(&envelope(json!({"ok": true}))), "other", "session/list")
        .unwrap_err();
    assert!(matches!(err, DshError::Protocol(_)), "{err:?}");
}

#[test]
fn error_result_becomes_rpc_error() {
    let result = read_rpc_envelope(
        Some(&envelope(json!({
            "ok": false,
            "error": {"code": "session/not-found", "message": "gone", "details": {"id": "x"}}
        }))),
        "rpc-1",
        "session/get",
    )
    .unwrap();
    match result {
        RpcResult::Err(e) => {
            assert_eq!(e.code, "session/not-found");
            assert_eq!(e.message, "gone");
            assert_eq!(e.details["id"], "x");
        }
        other => panic!("expected RpcError, got {other:?}"),
    }
}

#[test]
fn non_envelope_is_protocol_error() {
    let mut bad = serde_json::Map::new();
    bad.insert("type".into(), json!("something-else"));
    assert!(matches!(
        read_rpc_envelope(Some(&bad), "rpc-1", "x/y"),
        Err(DshError::Protocol(_))
    ));
    assert!(matches!(
        read_rpc_envelope(None, "rpc-1", "x/y"),
        Err(DshError::Protocol(_))
    ));
}

#[test]
fn endpoint_validation() {
    assert!(check_remote_endpoint("session/list").is_ok());
    assert!(check_remote_endpoint("$events/result").is_ok());
    assert!(check_remote_endpoint("").is_err());
    assert!(check_remote_endpoint("a//b").is_err());
    assert!(check_remote_endpoint("a/../b").is_err());
    assert!(check_remote_endpoint("a b").is_err());
}

#[test]
fn status_messages() {
    assert!(http_rpc_status_message(401, "session/list").contains("not authenticated"));
    assert!(http_rpc_status_message(403, "session/list").contains("trust fence"));
    assert!(http_rpc_status_message(500, "session/list").contains("HTTP 500"));
}
