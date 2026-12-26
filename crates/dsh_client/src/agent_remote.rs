//! One logical channel over the existing RPC/mux carrier. Each watch belongs
//! to this instance; the shared mux and Host process survive its disposal.
//! Ported from `packages/dsh_client`'s `agent_backends_remote.dart`.

use crate::agent_backends::{AgentSessionCost, AgentTurnTarget};
use crate::agent_feeds::AgentFeeds;
use crate::DshClient;
use dsh_core::error::{DshError, DshResult, RemoteError};
use dsh_core::json::{as_int, as_list_or_empty, as_map_or_empty, as_string};
use dsh_core::mux::{MuxStream, StreamEvent};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const AGENT_BACKENDS_CALL_ENDPOINT: &str = "agentBackends/call";
pub const AGENT_BACKENDS_WATCH_ENDPOINT: &str = "agentBackends/watch";

struct AgentRemoteOperation {
    reply: Mutex<Option<tokio::sync::oneshot::Sender<DshResult<Value>>>>,
    current: AtomicBool,
    attachment_key: Mutex<Option<String>>,
    watch: Mutex<Option<Arc<AgentRemoteWatch>>>,
}

struct AgentRemoteWatch {
    key: String,
    stream: Arc<MuxStream>,
    first: Mutex<Option<tokio::sync::oneshot::Sender<DshResult<Value>>>>,
    attached: AtomicBool,
    ready_for_push: AtomicBool,
    terminal: AtomicBool,
    deferred: Mutex<Vec<crate::agent_backends::AgentChannelPush>>,
}

impl AgentRemoteWatch {
    fn new(key: String, stream: Arc<MuxStream>) -> (Arc<Self>, tokio::sync::oneshot::Receiver<DshResult<Value>>) {
        let (first, first_rx) = tokio::sync::oneshot::channel();
        (
            Arc::new(AgentRemoteWatch {
                key,
                stream,
                first: Mutex::new(Some(first)),
                attached: AtomicBool::new(false),
                ready_for_push: AtomicBool::new(false),
                terminal: AtomicBool::new(false),
                deferred: Mutex::new(Vec::new()),
            }),
            first_rx,
        )
    }
}

pub struct AgentRemoteChannel {
    self_weak: std::sync::OnceLock<std::sync::Weak<Self>>,
    client: Arc<DshClient>,
    pushes_tx: tokio::sync::broadcast::Sender<crate::agent_backends::AgentChannelPush>,
    watches: Mutex<HashMap<String, Arc<AgentRemoteWatch>>>,
    attaching: Mutex<HashMap<String, Arc<AgentRemoteOperation>>>,
    pending: Mutex<HashSet<usize>>,
    operations: Mutex<HashMap<usize, Arc<AgentRemoteOperation>>>,
    closed: AtomicBool,
    link_watch: Mutex<Option<tokio::sync::mpsc::UnboundedReceiver<StreamEvent>>>,
    link_stream: Mutex<Option<Arc<MuxStream>>>,
}

impl AgentRemoteChannel {
    pub fn new(client: Arc<DshClient>) -> Arc<Self> {
        let (pushes_tx, _) = tokio::sync::broadcast::channel(64);
        let channel = Arc::new(AgentRemoteChannel {
            self_weak: std::sync::OnceLock::new(),
            client,
            pushes_tx,
            watches: Mutex::new(HashMap::new()),
            attaching: Mutex::new(HashMap::new()),
            pending: Mutex::new(HashSet::new()),
            operations: Mutex::new(HashMap::new()),
            closed: AtomicBool::new(false),
            link_watch: Mutex::new(None),
            link_stream: Mutex::new(None),
        });
        let _ = channel.self_weak.set(Arc::downgrade(&channel));
        channel
    }

    pub fn pushes(&self) -> tokio::sync::broadcast::Receiver<crate::agent_backends::AgentChannelPush> {
        self.pushes_tx.subscribe()
    }

    /// The link's frames come as a watch and go out as `frames` calls, one
    /// at a time so they keep their order; what gathers meanwhile goes
    /// together.
    pub async fn link(&self, feeds: &Arc<AgentFeeds>) -> DshResult<bool> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(DshError::Closed("agent channel closed".into()));
        }
        let node = feeds.node().id.clone();
        let stream = self
            .client
            .mux()
            .open(
                AGENT_BACKENDS_WATCH_ENDPOINT,
                json!({"request": {"node": node}}).as_object().unwrap().clone(),
            )
            .await?;
        let mut rx = stream.subscribe();
        let (answer_tx, answer_rx) = tokio::sync::oneshot::channel::<Option<String>>();
        let outgoing: Arc<Mutex<Vec<Vec<Value>>>> = Arc::new(Mutex::new(Vec::new()));
        let sending = Arc::new(AtomicBool::new(false));
        let open = Arc::new(AtomicBool::new(true));
        let linked = Arc::new(AtomicBool::new(false));
        let client = self.client.clone();
        let channel = self.clone_arc();
        let feeds_for_send = feeds.clone();
        let node_for_send = node.clone();
        let open_for_task = open.clone();
        let sending_for_task = sending.clone();
        let outgoing_for_task = outgoing.clone();
        let linked_for_task = linked.clone();
        tokio::spawn(async move {
            // Incoming watch frames.
            let mut first = true;
            let mut answer_tx = Some(answer_tx);
            while let Some(event) = rx.recv().await {
                match event {
                    StreamEvent::Item(item) => {
                        let frame = as_map_or_empty(Some(&item));
                        if first {
                            first = false;
                            if let Some(tx) = answer_tx.take() {
                                let _ = tx.send(as_string(frame.get("node")).map(str::to_string));
                            }
                            continue;
                        }
                        for each in as_list_or_empty(frame.get("frames")) {
                            if let Some(frame_array) = each.as_array() {
                                feeds_for_send.receive(frame_array);
                            }
                        }
                    }
                    StreamEvent::End | StreamEvent::Error(_) => break,
                }
            }
            open_for_task.store(false, Ordering::SeqCst);
            if !linked_for_task.load(Ordering::SeqCst) {
                if let Some(tx) = answer_tx.take() {
                    let _ = tx.send(None);
                }
            }
        });
        let host = tokio::time::timeout(Duration::from_secs(30), answer_rx)
            .await
            .map_err(|_| DshError::Transport {
                message: "agent link ended".into(),
                cause: None,
            })?
            .map_err(|_| DshError::Transport {
                message: "agent link ended".into(),
                cause: None,
            })?;
        if host.is_none() {
            open.store(false, Ordering::SeqCst);
            stream.cancel().await;
            return Ok(false);
        }
        if !open.load(Ordering::SeqCst) {
            return Err(DshError::Transport {
                message: "agent link ended".into(),
                cause: None,
            });
        }
        linked.store(true, Ordering::SeqCst);
        let host = host.unwrap();
        let send_outgoing = outgoing.clone();
        let sending_flag = sending.clone();
        let open_flag = open.clone();
        let client_send = client.clone();
        let node_send = node.clone();
        feeds.linked(
            &host,
            Arc::new(move |frame| {
                send_outgoing.lock().unwrap().push(frame);
                if sending_flag.swap(true, Ordering::SeqCst) {
                    return;
                }
                let outgoing = send_outgoing.clone();
                let sending_flag = sending_flag.clone();
                let open_flag = open_flag.clone();
                let client_send = client_send.clone();
                let node_send = node_send.clone();
                tokio::spawn(async move {
                    while open_flag.load(Ordering::SeqCst) {
                        let frames: Vec<Vec<Value>> = std::mem::take(&mut *outgoing.lock().unwrap());
                        if frames.is_empty() {
                            break;
                        }
                        let mut request = Map::new();
                        request.insert("op".into(), Value::String("frames".into()));
                        request.insert("node".into(), Value::String(node_send.clone()));
                        request.insert(
                            "frames".into(),
                            Value::Array(frames.iter().map(|f| Value::Array(f.clone())).collect()),
                        );
                        if agent_remote_call(&client_send, request, Duration::from_secs(30))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    sending_flag.store(false, Ordering::SeqCst);
                });
            }),
        );
        let _ = (channel, outgoing_for_task, sending_for_task);
        Ok(true)
    }

    pub async fn request(
        &self,
        op: &str,
        args: Map<String, Value>,
        timeout: Duration,
    ) -> DshResult<Value> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(DshError::Closed("agent channel closed".into()));
        }
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        let operation = Arc::new(AgentRemoteOperation {
            reply: Mutex::new(Some(reply_tx)),
            current: AtomicBool::new(true),
            attachment_key: Mutex::new(None),
            watch: Mutex::new(None),
        });
        let id = Arc::as_ptr(&operation) as usize;
        self.pending.lock().unwrap().insert(id);
        self.operations.lock().unwrap().insert(id, operation.clone());
        let op_owned = op.to_string();
        let this = self.clone_arc();
        let operation_for_task = operation.clone();
        tokio::spawn(async move {
            let result = this
                .do_request(&op_owned, args, timeout, operation_for_task.clone())
                .await;
            if let Some(tx) = operation_for_task.reply.lock().unwrap().take() {
                let _ = tx.send(result);
            }
        });
        match tokio::time::timeout(timeout, reply_rx).await {
            Ok(Ok(result)) => {
                operation.current.store(false, Ordering::SeqCst);
                self.pending.lock().unwrap().remove(&id);
                self.operations.lock().unwrap().remove(&id);
                if let Some(key) = operation.attachment_key.lock().unwrap().clone() {
                    let mut attaching = self.attaching.lock().unwrap();
                    if attaching.get(&key).map(|o| Arc::ptr_eq(o, &operation)).unwrap_or(false) {
                        attaching.remove(&key);
                    }
                }
                result
            }
            Ok(Err(_)) => {
                operation.current.store(false, Ordering::SeqCst);
                self.pending.lock().unwrap().remove(&id);
                self.operations.lock().unwrap().remove(&id);
                Err(DshError::Transport {
                    message: format!("agent channel: {op} timed out"),
                    cause: None,
                })
            }
            Err(_) => {
                operation.current.store(false, Ordering::SeqCst);
                if let Some(watch) = operation.watch.lock().unwrap().clone() {
                    self.remove(watch).await;
                }
                self.pending.lock().unwrap().remove(&id);
                self.operations.lock().unwrap().remove(&id);
                Err(DshError::Transport {
                    message: format!("agent channel: {op} timed out"),
                    cause: None,
                })
            }
        }
    }

    async fn do_request(
        &self,
        op: &str,
        args: Map<String, Value>,
        timeout: Duration,
        operation: Arc<AgentRemoteOperation>,
    ) -> DshResult<Value> {
        let key = as_string(args.get("key")).unwrap_or("").to_string();
        if op == "detach" {
            self.detach(&key).await;
            return Ok(Value::Object(Map::new()));
        }
        if op == "attach" && args.get("feed") != Some(&Value::Bool(true)) {
            return self.attach(&key, operation).await;
        }
        // Match the channel contract: close removes this observer before
        // the Host broadcasts its terminal event to the remaining observers.
        if op == "close" {
            self.detach(&key).await;
            if self.closed.load(Ordering::SeqCst) || !operation.current.load(Ordering::SeqCst) {
                return Err(DshError::Closed("agent request is no longer current".into()));
            }
        }
        let feed = args.get("feed") == Some(&Value::Bool(true));
        let mut request = Map::new();
        request.insert("op".into(), Value::String(op.into()));
        for (k, v) in args {
            request.insert(k, v);
        }
        let result = agent_remote_call(&self.client, request, timeout).await?;
        if self.closed.load(Ordering::SeqCst) || !operation.current.load(Ordering::SeqCst) {
            return Err(DshError::Closed("agent request is no longer current".into()));
        }
        if op == "open" && !feed {
            // The watch snapshot also holds the events between open and watch.
            let key = result
                .as_object()
                .and_then(|m| as_string(m.get("key")))
                .unwrap_or("")
                .to_string();
            return self.attach(&key, operation).await;
        }
        Ok(result)
    }

    async fn attach(&self, key: &str, operation: Arc<AgentRemoteOperation>) -> DshResult<Value> {
        if key.is_empty() {
            return Err(DshError::Remote(RemoteError {
                code: "agent-backends/bad-request".into(),
                message: "key is required".into(),
                details: Default::default(),
            }));
        }
        *operation.attachment_key.lock().unwrap() = Some(key.to_string());
        self.attaching
            .lock()
            .unwrap()
            .insert(key.to_string(), operation.clone());
        if self.closed.load(Ordering::SeqCst) || !operation.current.load(Ordering::SeqCst) {
            return Err(DshError::Closed("agent attachment is no longer current".into()));
        }
        let previous = self.watches.lock().unwrap().remove(key);
        if let Some(previous) = previous {
            self.remove(previous).await;
        }
        let stream = self
            .client
            .mux()
            .open(
                AGENT_BACKENDS_WATCH_ENDPOINT,
                json!({"request": {"key": key}}).as_object().unwrap().clone(),
            )
            .await?;
        let (watch, first_rx) = AgentRemoteWatch::new(key.to_string(), stream.clone());
        *operation.watch.lock().unwrap() = Some(watch.clone());
        self.watches.lock().unwrap().insert(key.to_string(), watch.clone());
        let this = self.clone_arc();
        let watch_for_task = watch.clone();
        tokio::spawn(async move {
            let mut rx = watch_for_task.stream.subscribe();
            while let Some(event) = rx.recv().await {
                match event {
                    StreamEvent::Item(item) => this.receive(&watch_for_task, item),
                    StreamEvent::End | StreamEvent::Error(_) => {
                        if !watch_for_task.terminal.load(Ordering::SeqCst) {
                            this.lost(&watch_for_task).await;
                        }
                        break;
                    }
                }
            }
        });
        first_rx
            .await
            .map_err(|_| DshError::Transport {
                message: "agent attachment ended".into(),
                cause: None,
            })?
    }

    fn current(&self, watch: &Arc<AgentRemoteWatch>) -> bool {
        !self.closed.load(Ordering::SeqCst)
            && self
                .watches
                .lock()
                .unwrap()
                .get(&watch.key)
                .is_some_and(|current| Arc::ptr_eq(current, watch))
    }

    fn receive(&self, watch: &Arc<AgentRemoteWatch>, item: Value) {
        if !self.current(watch) || watch.terminal.load(Ordering::SeqCst) {
            return;
        }
        let frame = as_map_or_empty(Some(&item));
        // The Host's first frame is the attachment snapshot.
        if !watch.attached.swap(true, Ordering::SeqCst) {
            if let Some(tx) = watch.first.lock().unwrap().take() {
                let _ = tx.send(Ok(Value::Object(frame.clone())));
            }
            let this = self.clone_arc();
            let watch = watch.clone();
            tokio::spawn(async move {
                tokio::task::yield_now().await;
                if !this.current(&watch) {
                    return;
                }
                watch.ready_for_push.store(true, Ordering::SeqCst);
                let deferred: Vec<_> = watch.deferred.lock().unwrap().drain(..).collect();
                for push in deferred {
                    let _ = this.pushes_tx.send(push);
                }
                if watch.terminal.load(Ordering::SeqCst) {
                    this.remove(watch).await;
                }
            });
            return;
        }
        match frame.get("op").and_then(Value::as_str) {
            Some("events") => {
                let push = crate::agent_backends::AgentChannelPush::Events {
                    key: watch.key.clone(),
                    events: as_list_or_empty(frame.get("events"))
                        .iter()
                        .filter_map(|v| v.as_object().cloned())
                        .collect(),
                    turn: turn_of(&frame),
                    cost: AgentSessionCost::from_json(frame.get("cost")),
                };
                self.publish(watch, push);
            }
            Some("closed") => {
                watch.terminal.store(true, Ordering::SeqCst);
                let push = crate::agent_backends::AgentChannelPush::Closed {
                    key: watch.key.clone(),
                    reason: as_string(frame.get("reason")).unwrap_or("closed").to_string(),
                };
                self.publish(watch, push);
                if watch.ready_for_push.load(Ordering::SeqCst) {
                    let this = self.clone_arc();
                    let watch = watch.clone();
                    tokio::spawn(async move {
                        this.remove(watch).await;
                    });
                }
            }
            _ => {}
        }
    }

    fn publish(&self, watch: &Arc<AgentRemoteWatch>, push: crate::agent_backends::AgentChannelPush) {
        if watch.ready_for_push.load(Ordering::SeqCst) {
            let _ = self.pushes_tx.send(push);
        } else {
            watch.deferred.lock().unwrap().push(push);
        }
    }

    async fn lost(&self, watch: &Arc<AgentRemoteWatch>) {
        if !self.current(watch) {
            return;
        }
        if !watch.attached.load(Ordering::SeqCst) {
            self.remove(watch.clone()).await;
            return;
        }
        // AgentChannelDown means all this channel's attachments were lost.
        // It never closes another AgentChannel or the shared mux.
        let current: Vec<_> = self.watches.lock().unwrap().values().cloned().collect();
        for current in current {
            self.remove(current).await;
        }
        if !self.closed.load(Ordering::SeqCst) {
            let _ = self.pushes_tx.send(crate::agent_backends::AgentChannelPush::Down);
        }
    }

    async fn detach(&self, key: &str) {
        let pending = self.attaching.lock().unwrap().remove(key);
        if let Some(pending) = pending {
            pending.current.store(false, Ordering::SeqCst);
        }
        let watch = self.watches.lock().unwrap().remove(key);
        if let Some(watch) = watch {
            self.remove(watch).await;
        }
    }

    async fn remove(&self, watch: Arc<AgentRemoteWatch>) {
        if self
            .watches
            .lock()
            .unwrap()
            .get(&watch.key)
            .is_some_and(|current| Arc::ptr_eq(current, &watch))
        {
            self.watches.lock().unwrap().remove(&watch.key);
        }
        watch.deferred.lock().unwrap().clear();
        watch.stream.cancel().await;
    }

    pub async fn dispose(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        for operation in self.operations.lock().unwrap().values() {
            operation.current.store(false, Ordering::SeqCst);
        }
        if let Some(stream) = self.link_stream.lock().unwrap().take() {
            stream.cancel().await;
        }
        let watches: Vec<_> = self.watches.lock().unwrap().values().cloned().collect();
        for watch in watches {
            self.remove(watch).await;
        }
    }

    fn clone_arc(&self) -> Arc<Self> {
        self.self_weak
            .get()
            .and_then(std::sync::Weak::upgrade)
            .expect("AgentRemoteChannel used after Arc drop")
    }
}

fn turn_of(frame: &Map<String, Value>) -> Option<AgentTurnTarget> {
    let instance_id = as_string(frame.get("instanceId"))?;
    let token = frame
        .get("activeTurn")
        .and_then(|v| v.as_object())
        .and_then(|m| as_int(m.get("turnToken")))?;
    Some(AgentTurnTarget {
        instance_id: instance_id.to_string(),
        turn_token: token,
    })
}

pub async fn agent_remote_call(
    client: &Arc<DshClient>,
    request: Map<String, Value>,
    timeout: Duration,
) -> DshResult<Value> {
    if !client.supports_endpoint(AGENT_BACKENDS_CALL_ENDPOINT) {
        return Err(DshError::Remote(RemoteError {
            code: "agent-backends/unsupported".into(),
            message: "This connection cannot reach agent backends".into(),
            details: Default::default(),
        }));
    }
    let value = match client
        .rpc()
        .call(
            AGENT_BACKENDS_CALL_ENDPOINT,
            json!({"request": Value::Object(request)})
                .as_object()
                .unwrap()
                .clone(),
            Some(timeout),
        )
        .await
    {
        Ok(value) => value,
        Err(DshError::Remote(e))
            if e.code == "METHOD_NOT_ALLOWED" || e.code == "gateway/invocation-unavailable" =>
        {
            return Err(DshError::Remote(RemoteError {
                code: "agent-backends/unsupported".into(),
                message: e.message,
                details: Default::default(),
            }));
        }
        Err(e) => return Err(e),
    };
    let Some(reply) = value.as_ref().and_then(|v| v.as_object()) else {
        return Err(DshError::Protocol("agent-backends: invalid reply".into()));
    };
    if reply.get("ok") == Some(&Value::Bool(true)) {
        return Ok(reply.get("result").cloned().unwrap_or(Value::Null));
    }
    let error = reply.get("error").and_then(|v| v.as_object());
    Err(DshError::Remote(RemoteError {
        code: format!(
            "agent-backends/{}",
            error.and_then(|e| as_string(e.get("code"))).unwrap_or("failed")
        ),
        message: error
            .and_then(|e| as_string(e.get("message")))
            .unwrap_or("")
            .to_string(),
        details: Default::default(),
    }))
}
