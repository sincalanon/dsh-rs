//! `ChatTranscript` folds `DshEvent`s into renderable chat items.

use dsh_client::model::*;
use dsh_client::transcript::*;
use serde_json::json;

fn log_event(seq: i64, ty: &str, data: serde_json::Value) -> SessionLogEvent {
    SessionLogEvent::from_json(Some(&json!({
        "seq": seq, "time": seq * 10, "type": ty, "data": data
    })))
}

fn snapshot(cursor: i64, events: Vec<SessionLogEvent>) -> DshEvent {
    let records: Vec<_> = events
        .iter()
        .map(|e| json!({"event": {"seq": e.seq, "time": e.time_ms, "type": e.type_, "data": e.data}}))
        .collect();
    DshEvent::Snapshot(Box::new(SessionSnapshot::from_json(
        "s1",
        Some(&json!({
            "header": {"id": "s1", "version": 4, "createdAt": 5, "isSeeded": false},
            "cursor": cursor,
            "records": records,
            "hasMore": false,
            "projections": {"asOfSeq": cursor, "values": {}},
            "assistantStream": {"revision": 1}
        })),
        false,
    )))
}

#[test]
fn snapshot_folds_user_and_assistant() {
    let mut transcript = ChatTranscript::new(false);
    let user = log_event(
        1,
        "user/message",
        json!({
            "id": "m1", "role": "user",
            "content": [{"type": "text", "text": "hello"}],
            "source": {"kind": "user", "rpcId": "req-1"}
        }),
    );
    let assistant = log_event(
        2,
        "assistant/message",
        json!({
            "turn": 1, "step": 1,
            "message": {
                "id": "m2", "role": "assistant",
                "content": [{"type": "text", "text": "hi there"}],
                "source": {"kind": "model", "model": "deepseek-chat"}
            }
        }),
    );
    assert!(transcript.apply(&snapshot(2, vec![user, assistant])));
    let items = transcript.items();
    assert_eq!(items.len(), 2);
    match &items[0] {
        ChatItem::User(u) => {
            assert_eq!(u.text, "hello");
            assert_eq!(u.request_id.as_deref(), Some("req-1"));
        }
        other => panic!("expected User, got {other:?}"),
    }
    match &items[1] {
        ChatItem::Assistant(a) => {
            assert_eq!(a.text, "hi there");
            assert_eq!(a.model.as_deref(), Some("deepseek-chat"));
        }
        other => panic!("expected Assistant, got {other:?}"),
    }
}

#[test]
fn synthetic_user_messages_hidden_by_default() {
    let mut transcript = ChatTranscript::new(false);
    let synthetic = log_event(
        1,
        "user/message",
        json!({
            "id": "m1", "role": "user",
            "content": [{"type": "text", "text": "context"}],
            "source": {"kind": "runtime-context"}
        }),
    );
    transcript.apply(&snapshot(1, vec![synthetic]));
    assert!(transcript.items().is_empty());

    let mut shown = ChatTranscript::new(true);
    let synthetic = log_event(
        1,
        "user/message",
        json!({
            "id": "m1", "role": "user",
            "content": [{"type": "text", "text": "context"}],
            "source": {"kind": "runtime-context"}
        }),
    );
    shown.apply(&snapshot(1, vec![synthetic]));
    assert_eq!(shown.items().len(), 1);
}

#[test]
fn tool_lifecycle_running_then_succeeded() {
    let mut transcript = ChatTranscript::new(false);
    transcript.apply(&snapshot(
        0,
        vec![log_event(1, "turn/start", json!({"turn": 1}))],
    ));
    transcript.apply(&DshEvent::Log(log_event(
        2,
        "tool/call",
        json!({"turn": 1, "step": 1, "callId": "c1", "name": "bash", "arguments": "{}"}),
    )));
    let items = transcript.items();
    assert_eq!(items.len(), 1);
    match &items[0] {
        ChatItem::Tool(t) => assert_eq!(t.status, ToolStatus::Running),
        other => panic!("expected Tool, got {other:?}"),
    }
    transcript.apply(&DshEvent::Log(log_event(
        3,
        "tool/result",
        json!({
            "turn": 1, "step": 1, "callId": "c1",
            "message": {"id": "r1", "role": "tool", "content": [{"type": "text", "text": "done"}]}
        }),
    )));
    let items = transcript.items();
    match &items[0] {
        ChatItem::Tool(t) => {
            assert_eq!(t.status, ToolStatus::Succeeded);
            assert_eq!(t.result_text(), "done");
        }
        other => panic!("expected Tool, got {other:?}"),
    }
}

#[test]
fn turn_end_marks_unresolved_tools_cancelled() {
    let mut transcript = ChatTranscript::new(false);
    transcript.apply(&DshEvent::Log(log_event(
        1,
        "tool/call",
        json!({"turn": 1, "step": 1, "callId": "c1", "name": "bash", "arguments": "{}"}),
    )));
    transcript.apply(&DshEvent::Log(log_event(
        2,
        "turn/end",
        json!({"turn": 1, "reason": {"kind": "aborted"}}),
    )));
    let items = transcript.items();
    match &items[0] {
        ChatItem::Tool(t) => assert_eq!(t.status, ToolStatus::Cancelled),
        other => panic!("expected Tool, got {other:?}"),
    }
    // The turn/end notice follows.
    assert!(matches!(items[1], ChatItem::Notice(_)));
}

#[test]
fn streaming_draft_then_durable_message() {
    let mut transcript = ChatTranscript::new(false);
    transcript.apply(&snapshot(0, vec![]));
    let started = DshEvent::AssistantStream(AssistantStreamEvent::from_frame(&json!({
        "type": "start", "attemptId": "a1", "revision": 1, "turn": 1, "step": 1, "startedAfterSeq": 0
    })));
    assert!(transcript.apply(&started));
    let chunk = DshEvent::AssistantStream(AssistantStreamEvent::from_frame(&json!({
        "type": "chunk", "attemptId": "a1", "revision": 2, "index": 0, "time": 100,
        "chunk": {"type": "text-delta", "index": 0, "text": "Hello"}
    })));
    assert!(transcript.apply(&chunk));
    let items = transcript.items();
    assert_eq!(items.len(), 1);
    match &items[0] {
        ChatItem::Assistant(a) => {
            assert!(a.streaming);
            assert_eq!(a.text, "Hello");
        }
        other => panic!("expected Assistant draft, got {other:?}"),
    }
    // Duplicate index is dropped.
    assert!(!transcript.apply(&chunk));
    // Durable message replaces the draft.
    transcript.apply(&DshEvent::Log(log_event(
        1,
        "assistant/message",
        json!({
            "turn": 1, "step": 1,
            "message": {
                "id": "m2", "role": "assistant",
                "content": [{"type": "text", "text": "Hello world"}],
                "source": {"kind": "model"}
            }
        }),
    )));
    let items = transcript.items();
    assert_eq!(items.len(), 1);
    match &items[0] {
        ChatItem::Assistant(a) => {
            assert!(!a.streaming);
            assert_eq!(a.text, "Hello world");
        }
        other => panic!("expected Assistant, got {other:?}"),
    }
}

#[test]
fn approval_request_marks_tool_awaiting() {
    let mut transcript = ChatTranscript::new(false);
    transcript.apply(&DshEvent::Log(log_event(
        1,
        "tool/call",
        json!({"turn": 1, "step": 1, "callId": "c1", "name": "bash", "arguments": "{}"}),
    )));
    transcript.apply(&DshEvent::Log(log_event(
        2,
        "approval/asked",
        json!({"id": "ap1", "callId": "c1", "toolName": "bash"}),
    )));
    transcript.apply(&DshEvent::Host(dsh_core::model::HostEvent::ApprovalRequested {
        event_id: "ap1".into(),
        agent_id: "s1".into(),
        request: json!({"toolName": "bash", "callId": "c1"}),
    }));
    let items = transcript.items();
    match &items[0] {
        ChatItem::Tool(t) => {
            assert_eq!(t.status, ToolStatus::AwaitingApproval);
            assert!(t.pending_approval.is_some());
        }
        other => panic!("expected Tool, got {other:?}"),
    }
    assert_eq!(transcript.pending_approvals().len(), 1);
}
