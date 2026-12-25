//! HostEvent parsing parity with Dart `models.dart` `HostEvent.fromFrame`.

use dsh_core::model::HostEvent;
use serde_json::json;

#[test]
fn ready_frame() {
    let event = HostEvent::from_frame(&json!({
        "type": "ready",
        "clientId": "c1",
        "host": {"home": "/root"}
    }));
    assert_eq!(
        event,
        HostEvent::Ready {
            client_id: "c1".into(),
            home: "/root".into()
        }
    );
}

#[test]
fn emit_session_status() {
    let event = HostEvent::from_frame(&json!({
        "type": "emit",
        "event": "api-session/status",
        "args": ["s1", true]
    }));
    assert_eq!(
        event,
        HostEvent::SessionStatus {
            session_id: "s1".into(),
            running: true
        }
    );
}

#[test]
fn emit_unknown_kept_verbatim() {
    let event = HostEvent::from_frame(&json!({
        "type": "emit",
        "event": "llm/adapters-updated",
        "args": [1, 2]
    }));
    match event {
        HostEvent::Unknown { event, .. } => assert_eq!(event, "llm/adapters-updated"),
        other => panic!("expected Unknown, got {other:?}"),
    }
}

#[test]
fn waterfall_approval() {
    let event = HostEvent::from_frame(&json!({
        "type": "waterfall",
        "event": "approval/request",
        "eventId": "e1",
        "agentId": "a1",
        "request": {"tool": "bash"}
    }));
    match event {
        HostEvent::ApprovalRequested {
            event_id,
            agent_id,
            request,
        } => {
            assert_eq!(event_id, "e1");
            assert_eq!(agent_id, "a1");
            assert_eq!(request["tool"], "bash");
        }
        other => panic!("expected ApprovalRequested, got {other:?}"),
    }
}

#[test]
fn cancel_frame() {
    let event = HostEvent::from_frame(&json!({"type": "cancel", "eventId": "e9"}));
    assert_eq!(
        event,
        HostEvent::RequestCancelled {
            event_id: "e9".into()
        }
    );
}

#[test]
fn malformed_frames_never_panic() {
    for frame in [json!(null), json!("x"), json!({"type": 42}), json!({})] {
        let _ = HostEvent::from_frame(&frame);
    }
}
