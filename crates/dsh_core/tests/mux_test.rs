//! Mux behaviour with an in-memory mock carrier: ready handshake, pending
//! opens flushed on ready, `$events` loss triggers reconnect, and the
//! generation counter increments per ready.

use async_trait::async_trait;
use dsh_core::carrier::{Carrier, FrameHandler, LossHandler, MuxLink, MuxOptions};
use dsh_core::error::{DshError, DshResult};
use dsh_core::model::HostEvent;
use dsh_core::mux::{ConnectionState, DshMux, StreamEvent};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// A mock link that records opens and lets the test push frames manually.
struct MockLink {
    started: AtomicBool,
    on_frame: Mutex<Option<FrameHandler>>,
    on_lost: Mutex<Option<LossHandler>>,
    opened: Mutex<Vec<(String, String, Value)>>,
    lost_fired: AtomicBool,
}

impl MockLink {
    fn new() -> Arc<Self> {
        Arc::new(MockLink {
            started: AtomicBool::new(false),
            on_frame: Mutex::new(None),
            on_lost: Mutex::new(None),
            opened: Mutex::new(Vec::new()),
            lost_fired: AtomicBool::new(false),
        })
    }

    fn push_frame(&self, frame: Value) {
        if let Some(handler) = self.on_frame.lock().unwrap().as_ref() {
            handler(frame);
        }
    }

    fn fire_lost(&self, failure: DshError) {
        if self.lost_fired.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Some(handler) = self.on_lost.lock().unwrap().as_ref() {
            handler(failure, None);
        }
    }

    fn send_ready(&self, client_id: &str) {
        self.push_frame(json!({
            "type": "item",
            "streamId": self.events_stream_id(),
            "value": {"type": "ready", "clientId": client_id, "host": {"home": "/home"}}
        }));
    }

    fn events_stream_id(&self) -> String {
        self.opened
            .lock()
            .unwrap()
            .iter()
            .find(|(_, endpoint, _)| endpoint == "$events")
            .map(|(id, _, _)| id.clone())
            .expect("events stream opened")
    }
}

#[async_trait]
impl MuxLink for MockLink {
    fn start(&self, on_frame: FrameHandler, on_lost: LossHandler) {
        self.started.store(true, Ordering::SeqCst);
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

    async fn close(&self, _code: u16, _reason: &str) {
        self.fire_lost(DshError::CarrierLost("close".into()));
    }
}

struct MockCarrier {
    links: Mutex<VecDeque<Arc<MockLink>>>,
    fail_next: AtomicBool,
}

impl MockCarrier {
    fn new() -> Arc<Self> {
        Arc::new(MockCarrier {
            links: Mutex::new(VecDeque::new()),
            fail_next: AtomicBool::new(false),
        })
    }

    fn push_link(&self, link: Arc<MockLink>) {
        self.links.lock().unwrap().push_back(link);
    }

    fn fail_next_open(&self) {
        self.fail_next.store(true, Ordering::SeqCst);
    }
}

#[async_trait]
impl Carrier for MockCarrier {
    fn kind(&self) -> &str {
        "mock"
    }

    async fn call(
        &self,
        _endpoint: &str,
        _args: serde_json::Map<String, Value>,
        _timeout: Option<Duration>,
    ) -> DshResult<dsh_core::rpc::RpcResult> {
        Ok(dsh_core::rpc::RpcResult::Ok(None))
    }

    async fn open_link(&self, _options: &MuxOptions) -> DshResult<Arc<dyn MuxLink>> {
        if self.fail_next.swap(false, Ordering::SeqCst) {
            return Err(DshError::Transport {
                message: "boom".into(),
                cause: None,
            });
        }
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

fn test_options() -> MuxOptions {
    MuxOptions {
        ready_timeout: Duration::from_secs(2),
        ping_interval: None,
        loopback_ping_interval: None,
        retry_caps: vec![Duration::from_millis(10), Duration::from_millis(20)],
        auto_reconnect: true,
    }
}

#[tokio::test]
async fn ready_handshake_and_pending_open() {
    let carrier = MockCarrier::new();
    let link = MockLink::new();
    carrier.push_link(link.clone());
    let mux = DshMux::new(carrier, test_options());

    // Open a stream before ready: it must be queued, not sent.
    let stream = mux
        .open("session/follow", serde_json::Map::new())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(link.opened.lock().unwrap().len(), 1, "only $events open");
    assert_eq!(link.opened.lock().unwrap()[0].1, "$events");

    // Drive ready; the pending open must flush.
    link.send_ready("c1");
    let generation = tokio::time::timeout(Duration::from_secs(1), mux.ready(None))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(generation.number, 1);
    assert_eq!(generation.client_id, "c1");
    assert_eq!(link.opened.lock().unwrap().len(), 2);
    assert_eq!(link.opened.lock().unwrap()[1].1, "session/follow");

    // An $events emit reaches host_events.
    let mut host_events = mux.host_events();
    link.push_frame(json!({
        "type": "item",
        "streamId": link.events_stream_id(),
        "value": {"type": "emit", "event": "api-session/status", "args": ["s1", true]}
    }));
    let event = tokio::time::timeout(Duration::from_secs(1), host_events.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        event,
        HostEvent::SessionStatus {
            session_id: "s1".into(),
            running: true
        }
    );

    // A stream item reaches the subscriber.
    let mut rx = stream.subscribe();
    link.push_frame(json!({
        "type": "item",
        "streamId": stream.stream_id,
        "value": {"type": "snapshot"}
    }));
    let item = tokio::time::timeout(Duration::from_secs(1), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(item, StreamEvent::Item(json!({"type": "snapshot"})));

    mux.close().await;
}

#[tokio::test]
async fn loss_reconnects_with_new_generation() {
    let carrier = MockCarrier::new();
    let link1 = MockLink::new();
    let link2 = MockLink::new();
    carrier.push_link(link1.clone());
    carrier.push_link(link2.clone());
    let mux = DshMux::new(carrier, test_options());

    let ready_task = {
        let mux = mux.clone();
        tokio::spawn(async move { mux.ready(None).await })
    };
    tokio::time::sleep(Duration::from_millis(30)).await;
    link1.send_ready("c1");
    let gen = tokio::time::timeout(Duration::from_secs(1), ready_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(gen.number, 1);

    // Drop the link: mux must retry and open a fresh link.
    link1.fire_lost(DshError::CarrierLost("socket gone".into()));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(link2.started.load(Ordering::SeqCst), "second link started");
    link2.send_ready("c2");
    let gen2 = tokio::time::timeout(Duration::from_secs(1), mux.ready(None))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(gen2.number, 2);
    assert_eq!(gen2.client_id, "c2");
    assert_eq!(mux.state().await, ConnectionState::Connected);

    mux.close().await;
}

#[tokio::test]
async fn transient_failure_retries_and_recovers() {
    let carrier = MockCarrier::new();
    carrier.fail_next_open();
    let mux = DshMux::new(carrier.clone(), test_options());
    let link = MockLink::new();
    carrier.push_link(link.clone());
    let ready_task = {
        let mux = mux.clone();
        tokio::spawn(async move { mux.ready(None).await })
    };
    // Wait until the retry opened the link (first attempt failed).
    for _ in 0..50 {
        if !link.opened.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    link.send_ready("c9");
    let gen = tokio::time::timeout(Duration::from_secs(2), ready_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(gen.number, 1);
    mux.close().await;
}

#[tokio::test]
async fn pending_requests_track_approvals() {
    let carrier = MockCarrier::new();
    let link = MockLink::new();
    carrier.push_link(link.clone());
    let mux = DshMux::new(carrier, test_options());
    let ready_task = {
        let mux = mux.clone();
        tokio::spawn(async move { mux.ready(None).await })
    };
    tokio::time::sleep(Duration::from_millis(30)).await;
    link.send_ready("c1");
    let _ = tokio::time::timeout(Duration::from_secs(1), ready_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();

    link.push_frame(json!({
        "type": "item",
        "streamId": link.events_stream_id(),
        "value": {
            "type": "waterfall",
            "event": "approval/request",
            "eventId": "e1",
            "agentId": "a1",
            "request": {"tool": "bash"}
        }
    }));
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(mux.pending_requests().await.len(), 1);

    mux.resolve_pending_request("e1").await;
    assert!(mux.pending_requests().await.is_empty());

    mux.close().await;
}
