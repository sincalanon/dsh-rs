//! `watch()` integration against an in-memory mock carrier: snapshot first,
//! contiguous seq delivery, gap repair via `session/page`, and assistant
//! stream revision checks.

use async_trait::async_trait;
use dsh_client::model::*;
use dsh_client::{DshClient, WatchOptions};
use dsh_core::carrier::{Carrier, FrameHandler, LossHandler, MuxLink, MuxOptions};
use dsh_core::error::{DshError, DshResult};
use dsh_core::rpc::RpcResult;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

struct MockLink {
    on_frame: Mutex<Option<FrameHandler>>,
    on_lost: Mutex<Option<LossHandler>>,
    opened: Mutex<Vec<(String, String, Value)>>,
}

impl MockLink {
    fn new() -> Arc<Self> {
        Arc::new(MockLink {
            on_frame: Mutex::new(None),
            on_lost: Mutex::new(None),
            opened: Mutex::new(Vec::new()),
        })
    }

    fn push(&self, frame: Value) {
        if let Some(handler) = self.on_frame.lock().unwrap().as_ref() {
            handler(frame);
        }
    }

    fn events_id(&self) -> String {
        self.opened
            .lock()
            .unwrap()
            .iter()
            .find(|(_, endpoint, _)| endpoint == "$events")
            .map(|(id, _, _)| id.clone())
            .expect("events stream opened")
    }

    fn follow_id(&self) -> String {
        self.opened
            .lock()
            .unwrap()
            .iter()
            .find(|(_, endpoint, _)| endpoint == "session/follow")
            .map(|(id, _, _)| id.clone())
            .expect("follow stream opened")
    }

    fn send_ready(&self, client_id: &str) {
        self.push(json!({
            "type": "item",
            "streamId": self.events_id(),
            "value": {"type": "ready", "clientId": client_id, "host": {"home": "/home"}}
        }));
    }

    fn send_follow(&self, value: Value) {
        self.push(json!({
            "type": "item",
            "streamId": self.follow_id(),
            "value": value
        }));
    }
}

#[async_trait]
impl MuxLink for MockLink {
    fn start(&self, on_frame: FrameHandler, on_lost: LossHandler) {
        *self.on_frame.lock().unwrap() = Some(on_frame);
        *self.on_lost.lock().unwrap() = Some(on_lost);
    }

    fn open(&self, stream_id: &str, endpoint: &str, payload: &Value) {
        self.opened
            .lock()
            .unwrap()
            .push((stream_id.to_string(), endpoint.to_string(), payload.clone()));
    }

    fn send_item(&self, _stream_id: &str, _value: &Value) {}
    fn end_uplink(&self, _stream_id: &str) {}
    fn cancel(&self, _stream_id: &str) {}

    async fn close(&self, _code: u16, _reason: &str) {}
}

struct MockCarrier {
    links: Mutex<VecDeque<Arc<MockLink>>>,
    /// Canned `session/page` responses, keyed by `beforeSeq`.
    history_pages: Mutex<Vec<Value>>,
    calls: Mutex<Vec<(String, serde_json::Map<String, Value>)>>,
}

impl MockCarrier {
    fn new() -> Arc<Self> {
        Arc::new(MockCarrier {
            links: Mutex::new(VecDeque::new()),
            history_pages: Mutex::new(Vec::new()),
            calls: Mutex::new(Vec::new()),
        })
    }

    fn push_link(&self, link: Arc<MockLink>) {
        self.links.lock().unwrap().push_back(link);
    }
}

#[async_trait]
impl Carrier for MockCarrier {
    fn kind(&self) -> &str {
        "mock"
    }

    async fn call(
        &self,
        endpoint: &str,
        args: serde_json::Map<String, Value>,
        _timeout: Option<Duration>,
    ) -> DshResult<RpcResult> {
        self.calls.lock().unwrap().push((endpoint.to_string(), args));
        match endpoint {
            "session/page" => {
                let pages = self.history_pages.lock().unwrap();
                let page = pages.first().cloned().unwrap_or(json!({"records": [], "hasMore": false}));
                Ok(RpcResult::Ok(Some(page)))
            }
            "session/list" => Ok(RpcResult::Ok(Some(json!({"items": []})))),
            _ => Ok(RpcResult::Ok(None)),
        }
    }

    async fn open_link(&self, _options: &MuxOptions) -> DshResult<Arc<dyn MuxLink>> {
        self.links
            .lock()
            .unwrap()
            .pop_front()
            .map(|l| l as Arc<dyn MuxLink>)
            .ok_or_else(|| DshError::Transport {
                message: "no mock link queued".into(),
                cause: None,
            })
    }

    async fn close(&self) {}
}

fn client(carrier: Arc<MockCarrier>) -> Arc<DshClient> {
    Arc::new(DshClient::with_carrier(
        carrier,
        MuxOptions {
            ready_timeout: Duration::from_secs(2),
            ping_interval: None,
            loopback_ping_interval: None,
            retry_caps: vec![Duration::from_millis(10)],
            auto_reconnect: true,
        },
    ))
}

fn snapshot(cursor: i64, events: Vec<Value>) -> Value {
    json!({
        "type": "snapshot",
        "header": {"id": "s1", "version": 4, "createdAt": 5, "isSeeded": false},
        "cursor": cursor,
        "records": events.iter().map(|e| json!({"event": e})).collect::<Vec<_>>(),
        "hasMore": false,
        "projections": {"asOfSeq": cursor, "values": {}},
        "assistantStream": {"revision": 1}
    })
}

fn log_event(seq: i64, ty: &str) -> Value {
    json!({"seq": seq, "time": seq * 10, "type": ty, "data": {"turn": 1}})
}

#[tokio::test]
async fn watch_snapshot_then_contiguous_events() {
    let carrier = MockCarrier::new();
    let link = MockLink::new();
    carrier.push_link(link.clone());
    let client = client(carrier.clone());

    let mut events = client.watch("s1", WatchOptions::default());
    tokio::time::sleep(Duration::from_millis(30)).await;
    link.send_ready("c1");
    tokio::time::sleep(Duration::from_millis(30)).await;

    // First follow frame must be a snapshot.
    link.send_follow(snapshot(2, vec![log_event(1, "turn/start"), log_event(2, "turn/end")]));
    let first = loop {
        let event = tokio::time::timeout(Duration::from_secs(1), events.recv())
            .await
            .unwrap()
            .unwrap();
        if matches!(event, DshEvent::Snapshot(_)) {
            break event;
        }
    };
    match first {
        DshEvent::Snapshot(s) => {
            assert_eq!(s.cursor, 2);
            assert_eq!(s.events.len(), 2);
        }
        other => panic!("expected snapshot, got {other:?}"),
    }

    // Contiguous durable event.
    link.send_follow(json!({"type": "event", "event": log_event(3, "tool/call")}));
    let next = tokio::time::timeout(Duration::from_secs(1), events.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(next, DshEvent::Log(e) if e.seq == 3));

    // Assistant stream frame with the right revision.
    link.send_follow(json!({"type": "assistant-stream", "frame": {
        "type": "chunk", "attemptId": "a1", "revision": 2, "index": 0, "time": 100,
        "chunk": {"type": "text-delta", "index": 0, "text": "hi"}
    }}));
    let next = tokio::time::timeout(Duration::from_secs(1), events.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(next, DshEvent::AssistantStream(_)));

    client.close().await;
}

#[tokio::test]
async fn watch_gap_is_repaired_from_history() {
    let carrier = MockCarrier::new();
    let link = MockLink::new();
    carrier.push_link(link.clone());
    // History page fills seq 3..4 when the follow jumps 2 -> 5.
    carrier.history_pages.lock().unwrap().push(json!({
        "records": [
            {"event": log_event(3, "tool/call")},
            {"event": log_event(4, "tool/call")}
        ],
        "hasMore": false
    }));
    let client = client(carrier.clone());

    let mut events = client.watch("s1", WatchOptions::default());
    tokio::time::sleep(Duration::from_millis(30)).await;
    link.send_ready("c1");
    tokio::time::sleep(Duration::from_millis(30)).await;
    link.send_follow(snapshot(2, vec![log_event(1, "turn/start"), log_event(2, "turn/end")]));
    loop {
        let event = tokio::time::timeout(Duration::from_secs(1), events.recv())
            .await
            .unwrap()
            .unwrap();
        if matches!(event, DshEvent::Snapshot(_)) {
            break;
        }
    }

    // Gap: seq 5 arrives while last_seq is 2; watch must fill 3, 4 from history.
    link.send_follow(json!({"type": "event", "event": log_event(5, "turn/end")}));
    let mut seqs = Vec::new();
    for _ in 0..3 {
        let event = tokio::time::timeout(Duration::from_secs(1), events.recv())
            .await
            .unwrap()
            .unwrap();
        if let DshEvent::Log(e) = event {
            seqs.push(e.seq);
        }
    }
    assert_eq!(seqs, vec![3, 4, 5]);

    client.close().await;
}

#[tokio::test]
async fn list_sessions_and_prompt_wire_shape() {
    let carrier = MockCarrier::new();
    let client = client(carrier.clone());

    let sessions = client.list_sessions().await.unwrap();
    assert!(sessions.is_empty());

    let request_id = client
        .prompt("s1", "hello", &[], &[], Some("req-1"), PromptMode::Queue, Some("Asia/Shanghai"))
        .await
        .unwrap();
    assert_eq!(request_id, "req-1");
    let (endpoint, args) = {
        let calls = carrier.calls.lock().unwrap();
        calls.iter().find(|(e, _)| e == "session/prompt").unwrap().clone()
    };
    assert_eq!(endpoint, "session/prompt");
    assert_eq!(args["request"]["requestId"], "req-1");
    assert_eq!(args["request"]["mode"], "queue");
    assert_eq!(args["request"]["content"][0]["text"], "hello");
    assert_eq!(args["request"]["clientTimeZone"], "Asia/Shanghai");

    client.close().await;
}
