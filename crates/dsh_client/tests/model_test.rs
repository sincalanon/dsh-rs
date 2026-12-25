//! Model parsing parity with Dart `models.dart`.

use dsh_client::model::*;
use serde_json::json;

#[test]
fn session_summary_parses_hints() {
    let summary = SessionSummary::from_json(&json!({
        "sessionId": "s1",
        "updatedAt": 1700000000000_i64,
        "running": true,
        "blank": false,
        "agentAvailable": true,
        "cwd": "/data/ws",
        "origin": "subagent",
        "projections": {"asOfSeq": 12, "values": {"title": "T"}, "kind": "cached"}
    }));
    assert_eq!(summary.session_id, "s1");
    assert!(summary.running);
    assert!(summary.is_subagent());
    assert_eq!(summary.title(), Some("T"));
    assert_eq!(summary.projections.as_of_seq, 12);
    assert_eq!(summary.projections_kind.as_deref(), Some("cached"));
}

#[test]
fn session_summary_defaults_on_missing_fields() {
    let summary = SessionSummary::from_json(&json!({}));
    assert_eq!(summary.session_id, "");
    assert!(!summary.running);
    assert_eq!(summary.projections.as_of_seq, -1);
}

#[test]
fn projections_with_value_keeps_later_seq() {
    let p = SessionProjections::empty();
    let p = p.with_value("title", json!("A"), 5);
    let p = p.with_value("title", json!("B"), 3); // older seq: ignored
    assert_eq!(p.title(), Some("A"));
    assert_eq!(p.as_of_seq, 5);
}

#[test]
fn log_event_parses_typed_fields() {
    let event = SessionLogEvent::from_json(Some(&json!({
        "seq": 7, "time": 1000, "type": "tool/call",
        "data": {"turn": 2, "step": 1, "callId": "c1", "name": "bash", "arguments": "{}"}
    })));
    assert_eq!(event.seq, 7);
    assert_eq!(event.type_, "tool/call");
    assert_eq!(event.turn(), 2);
    assert_eq!(event.data["callId"], "c1");
}

#[test]
fn snapshot_parses_window() {
    let snapshot = SessionSnapshot::from_json(
        "s1",
        Some(&json!({
            "header": {"id": "s1", "version": 4, "createdAt": 5, "isSeeded": false},
            "cursor": 3,
            "records": [
                {"event": {"seq": 1, "time": 1, "type": "turn/start", "data": {"turn": 1}}},
                {"event": {"seq": 2, "time": 2, "type": "turn/end", "data": {"turn": 1}}}
            ],
            "hasMore": true,
            "projections": {"asOfSeq": 3, "values": {}},
            "assistantStream": {"revision": 9}
        })),
        false,
    );
    assert_eq!(snapshot.cursor, 3);
    assert_eq!(snapshot.events.len(), 2);
    assert_eq!(snapshot.events[1].type_, "turn/end");
    assert_eq!(snapshot.assistant_revision, Some(9));
    assert!(snapshot.has_more);
}

#[test]
fn follow_frame_dispatch() {
    let event = parse_follow_frame(
        "s1",
        &json!({"type": "event", "event": {"seq": 1, "time": 1, "type": "turn/start", "data": {}}}),
        false,
    );
    assert!(matches!(event, DshEvent::Log(_)));
    let unknown = parse_follow_frame("s1", &json!({"type": "nope"}), false);
    assert!(matches!(unknown, DshEvent::UnknownFrame(_)));
}

#[test]
fn approval_request_from_waterfall() {
    let request = ApprovalRequest::from_waterfall(
        "e1",
        "s1",
        Some(&json!({
            "toolName": "bash",
            "callId": "c1",
            "reason": "runs commands",
            "displayReason": {"en": "Run a command?", "zh": "运行命令？"}
        })),
    );
    assert_eq!(request.session_id, "s1");
    assert_eq!(request.tool_name, "bash");
    assert_eq!(request.describe("zh"), "运行命令？");
    assert_eq!(request.describe("fr"), "Run a command?");
}

#[test]
fn prompt_image_roundtrip() {
    let image = PromptImage::from_bytes(b"\x89PNG", "image/png", Some("a.png".into()));
    let map = image.to_json();
    assert_eq!(map["type"], "image");
    assert_eq!(map["mediaType"], "image/png");
    assert_eq!(map["name"], "a.png");
}
