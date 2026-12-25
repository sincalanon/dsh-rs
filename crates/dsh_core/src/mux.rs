//! The `/api/remote.mux` WebSocket: many logical streams over one socket.
//!
//! Frames (JSON text, one per WebSocket message):
//! ```text
//! client -> host  {"type":"open","streamId":"<uuid>","endpoint":"session/follow","payload":{"args":{...}}}
//!                 {"type":"item","streamId":"..","value":...}     uplink item
//!                 {"type":"end","streamId":".."}                  uplink half-close
//!                 {"type":"cancel","streamId":".."}               stop
//! host -> client  {"type":"item","streamId":"..","value":...}
//!                 {"type":"end","streamId":".."}                 stream finished
//!                 {"type":"error","streamId":"..","error":{"code","message","details"}}
//! ```
//! The Gateway-internal `$events` stream (payload `{"args":{}}`) opens every
//! connection generation: its first item must be
//! `{"type":"ready","clientId":"..","host":{"home":".."}}`, after which it
//! carries `emit`, `waterfall` and `cancel` items.
//!
//! The physical link comes from a [`Carrier`]: the `/api/remote.mux`
//! WebSocket for [`HttpCarrier`], or an encrypted tunnel connection for
//! remote carriers. This module owns everything above one link: ready
//! handshake, generations, reconnect backoff and pending-request bookkeeping.
//!
//! Nothing is replayed across sockets: one-way notifications sent while
//! disconnected are lost, pending waterfalls (approvals, questions) are
//! redelivered with the same `eventId`, and every logical stream must be
//! reopened (follow streams start with a fresh snapshot). Settled requests
//! are neither replayed nor cancelled: watches reconcile them after Host ready.
//!
//! Ported from `mux.dart`. The Dart `MuxEventProvenance`/`MuxEventReceipt`
//! metadata-only receipts are not ported yet; `host_events` carries plain
//! [`HostEvent`] values. Always hold a [`DshMux`] behind an [`Arc`].

use crate::carrier::{Carrier, FrameHandler, LossHandler, MuxLink, MuxOptions, HOST_EVENTS_ENDPOINT};
use crate::error::{DshError, DshResult, RemoteError};
use crate::json::{as_string, uuid_v4};
use crate::model::HostEvent;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{broadcast, oneshot, Mutex as AsyncMutex};
use tokio::time::timeout;

/// One established connection generation (a socket whose `$events` stream
/// delivered `ready`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MuxGeneration {
    /// Increments on every successful (re)connect, starting at 1.
    pub number: i64,
    /// Must accompany `$events/result` replies sent during this generation.
    pub client_id: String,
    pub home: String,
}

/// Connection state of the mux, mirroring Dart's `DshConnectionState`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionState {
    Idle,
    Connecting,
    Reconnecting,
    Connected,
    Unauthorized,
    Closed,
}

/// One caller's ready wait; cancelling it leaves the shared mux running.
pub struct MuxReadyWait {
    pub future: oneshot::Receiver<DshResult<MuxGeneration>>,
    cancel: Arc<dyn Fn() + Send + Sync>,
}

impl MuxReadyWait {
    /// Releases a pending wait. Repeated calls and settled waits are unchanged.
    pub fn cancel(&self) {
        (self.cancel)();
    }
}

struct ReadyWaiter {
    tx: oneshot::Sender<DshResult<MuxGeneration>>,
}

struct MuxInner {
    state: ConnectionState,
    link: Option<Arc<dyn MuxLink>>,
    events_stream_id: Option<String>,
    generation: Option<MuxGeneration>,
    generation_counter: i64,
    attempt: usize,
    running: bool,
    closed: bool,
    ever_connected: bool,
    connecting: bool,
    last_error: Option<DshError>,
    streams: HashMap<String, Arc<MuxStream>>,
    pending_opens: Vec<Arc<MuxStream>>,
    ready_waiters: Vec<ReadyWaiter>,
    pending_requests: Vec<HostEvent>,
}

impl MuxInner {
    fn new() -> Self {
        MuxInner {
            state: ConnectionState::Idle,
            link: None,
            events_stream_id: None,
            generation: None,
            generation_counter: 0,
            attempt: 0,
            running: false,
            closed: false,
            ever_connected: false,
            connecting: false,
            last_error: None,
            streams: HashMap::new(),
            pending_opens: Vec::new(),
            ready_waiters: Vec::new(),
            pending_requests: Vec::new(),
        }
    }
}

pub struct DshMux {
    carrier: Arc<dyn Carrier>,
    pub options: MuxOptions,
    inner: AsyncMutex<MuxInner>,
    states_tx: broadcast::Sender<ConnectionState>,
    host_events_tx: broadcast::Sender<HostEvent>,
    generations_tx: broadcast::Sender<MuxGeneration>,
}

impl DshMux {
    pub fn new(carrier: Arc<dyn Carrier>, options: MuxOptions) -> Arc<Self> {
        let (states_tx, _) = broadcast::channel(16);
        let (host_events_tx, _) = broadcast::channel(256);
        let (generations_tx, _) = broadcast::channel(16);
        Arc::new(DshMux {
            carrier,
            options,
            inner: AsyncMutex::new(MuxInner::new()),
            states_tx,
            host_events_tx,
            generations_tx,
        })
    }

    pub async fn state(&self) -> ConnectionState {
        self.inner.lock().await.state
    }

    pub fn states(&self) -> broadcast::Receiver<ConnectionState> {
        self.states_tx.subscribe()
    }

    /// Parsed `$events` items after `ready` (broadcast; not replayed).
    pub fn host_events(&self) -> broadcast::Receiver<HostEvent> {
        self.host_events_tx.subscribe()
    }

    /// Fires on every new ready generation: reopen your logical streams.
    pub fn generations(&self) -> broadcast::Receiver<MuxGeneration> {
        self.generations_tx.subscribe()
    }

    pub async fn generation(&self) -> Option<MuxGeneration> {
        let inner = self.inner.lock().await;
        if inner.state == ConnectionState::Connected {
            inner.generation.clone()
        } else {
            None
        }
    }

    /// Number of the last accepted ready on this mux, or 0 before its first.
    /// Updated synchronously and retained across loss and close.
    pub async fn last_ready_generation_number(&self) -> i64 {
        self.inner.lock().await.generation_counter
    }

    pub async fn last_error(&self) -> Option<DshError> {
        self.inner.lock().await.last_error.clone()
    }

    /// Approval/question requests delivered in the current generation and not
    /// yet answered or cancelled, in arrival order.
    pub async fn pending_requests(&self) -> Vec<HostEvent> {
        self.inner.lock().await.pending_requests.clone()
    }

    /// Starts connecting (if needed) and resolves with the first ready generation.
    pub async fn start(self: &Arc<Self>, timeout_dur: Option<Duration>) -> DshResult<MuxGeneration> {
        self.ready(timeout_dur).await
    }

    /// Resolves once a generation is ready, starting the connection if idle.
    /// Fails immediately while `unauthorized` or after `close`.
    pub async fn ready(self: &Arc<Self>, timeout_dur: Option<Duration>) -> DshResult<MuxGeneration> {
        let (tx, rx) = oneshot::channel();
        {
            let mut inner = self.inner.lock().await;
            if inner.closed {
                return Err(DshError::Closed("mux closed".into()));
            }
            if inner.state == ConnectionState::Connected {
                if let Some(gen) = inner.generation.clone() {
                    return Ok(gen);
                }
            }
            if inner.state == ConnectionState::Unauthorized {
                if let Some(err) = inner.last_error.clone() {
                    return Err(err);
                }
            }
            inner.running = true;
            inner.ready_waiters.push(ReadyWaiter { tx });
        }
        self.ensure_connecting().await;
        match timeout_dur {
            Some(d) => match timeout(d, rx).await {
                Ok(Ok(result)) => result,
                Ok(Err(_)) => Err(DshError::Closed("ready waiter dropped".into())),
                Err(_) => {
                    let mut inner = self.inner.lock().await;
                    inner.ready_waiters.retain(|w| !w.tx.is_closed());
                    let last = inner.last_error.clone();
                    Err(DshError::Transport {
                        message: format!("no ready Host generation within {d:?}"),
                        cause: last.map(|e| e.to_string()),
                    })
                }
            },
            None => rx.await.unwrap_or_else(|_| Err(DshError::Closed("ready waiter dropped".into()))),
        }
    }

    /// Like [`ready`](Self::ready), but an owner can retire just its own pending wait.
    pub fn wait_ready(self: &Arc<Self>) -> MuxReadyWait {
        let (tx, rx) = oneshot::channel();
        let this = self.clone();
        let cancel: Arc<dyn Fn() + Send + Sync> = {
            let this = this.clone();
            Arc::new(move || {
                let this = this.clone();
                tokio::spawn(async move {
                    let mut inner = this.inner.lock().await;
                    inner.ready_waiters.retain(|w| !w.tx.is_closed());
                });
            })
        };
        tokio::spawn(async move {
            let mut inner = this.inner.lock().await;
            if inner.closed {
                let _ = tx.send(Err(DshError::Closed("mux closed".into())));
                return;
            }
            if inner.state == ConnectionState::Connected {
                if let Some(gen) = inner.generation.clone() {
                    let _ = tx.send(Ok(gen));
                    return;
                }
            }
            if inner.state == ConnectionState::Unauthorized {
                if let Some(err) = inner.last_error.clone() {
                    let _ = tx.send(Err(err));
                    return;
                }
            }
            inner.running = true;
            inner.ready_waiters.push(ReadyWaiter { tx });
            drop(inner);
            this.ensure_connecting().await;
        });
        MuxReadyWait { future: rx, cancel }
    }

    /// Drops the current socket (if any) and starts a fresh attempt now,
    /// resetting the backoff. Also the way out of `unauthorized` after a new
    /// login.
    pub async fn reconnect(self: &Arc<Self>) {
        let link = {
            let mut inner = self.inner.lock().await;
            if inner.closed {
                return;
            }
            inner.running = true;
            inner.attempt = 0;
            inner.link.take()
        };
        if let Some(link) = link {
            self.handle_loss(link.clone(), DshError::CarrierLost("reconnect requested".into()))
                .await;
            link.close(4000, "reconnect requested").await;
        }
        self.ensure_connecting().await;
    }

    /// Opens one logical stream. The `open` frame is sent once a generation is
    /// ready; if the socket drops first, or later, [`MuxStream::items`] fails
    /// with [`DshError::CarrierLost`] and the caller decides whether to reopen.
    pub async fn open(
        self: &Arc<Self>,
        endpoint: &str,
        args: serde_json::Map<String, Value>,
    ) -> DshResult<Arc<MuxStream>> {
        let stream = Arc::new(MuxStream::new(self.clone(), uuid_v4(), endpoint.to_string(), args));
        {
            let mut inner = self.inner.lock().await;
            if inner.closed {
                return Err(DshError::Closed("mux closed".into()));
            }
            if let Some(link) = inner.link.clone() {
                if inner.state == ConnectionState::Connected {
                    self.send_open_locked(&mut inner, link, stream.clone());
                    return Ok(stream);
                }
            }
            inner.pending_opens.push(stream.clone());
            inner.running = true;
        }
        self.ensure_connecting().await;
        Ok(stream)
    }

    /// Forget a pending request locally (after this client answered it; the
    /// Host only sends `cancel` to the *other* clients).
    pub async fn resolve_pending_request(&self, event_id: &str) {
        {
            let mut inner = self.inner.lock().await;
            inner
                .pending_requests
                .retain(|e| event_id_of(e) != Some(event_id));
        }
        let _ = self.host_events_tx.send(HostEvent::RequestCancelled {
            event_id: event_id.to_string(),
        });
    }

    pub async fn close(self: &Arc<Self>) {
        let (link, streams, pending, waiters) = {
            let mut inner = self.inner.lock().await;
            if inner.closed {
                return;
            }
            inner.closed = true;
            inner.running = false;
            let streams: Vec<_> = inner.streams.drain().map(|(_, s)| s).collect();
            let pending = std::mem::take(&mut inner.pending_opens);
            let waiters = std::mem::take(&mut inner.ready_waiters);
            let link = inner.link.take();
            inner.generation = None;
            if inner.state != ConnectionState::Closed {
                inner.state = ConnectionState::Closed;
                let _ = self.states_tx.send(ConnectionState::Closed);
            }
            (link, streams, pending, waiters)
        };
        for stream in streams.iter().chain(pending.iter()) {
            stream.fail(DshError::Closed("mux closed".into()));
        }
        for waiter in waiters {
            let _ = waiter.tx.send(Err(DshError::Closed("mux closed".into())));
        }
        if let Some(link) = link {
            link.close(1000, "client closed").await;
        }
    }

    fn send_open_locked(
        &self,
        inner: &mut MuxInner,
        link: Arc<dyn MuxLink>,
        stream: Arc<MuxStream>,
    ) {
        inner
            .streams
            .insert(stream.stream_id.clone(), stream.clone());
        let mut payload = serde_json::Map::new();
        payload.insert("args".into(), Value::Object(stream.args.clone()));
        link.open(&stream.stream_id, &stream.endpoint, &Value::Object(payload));
        stream.mark_opened(link);
        stream.flush_uplink();
    }

    async fn ensure_connecting(self: &Arc<Self>) {
        {
            let inner = self.inner.lock().await;
            if inner.closed || inner.connecting || inner.link.is_some() {
                return;
            }
        }
        {
            let mut inner = self.inner.lock().await;
            if inner.closed || inner.connecting || inner.link.is_some() {
                return;
            }
            inner.connecting = true;
        }
        self.clone().connect_once().await;
        self.inner.lock().await.connecting = false;
    }

    fn connect_once(self: Arc<Self>) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'static>> {
        Box::pin(async move {
            Self::connect_once_impl(self).await
        })
    }

    async fn connect_once_impl(self: Arc<Self>) {
        {
            let mut inner = self.inner.lock().await;
            inner.state = if inner.ever_connected {
                ConnectionState::Reconnecting
            } else {
                ConnectionState::Connecting
            };
            let _ = self.states_tx.send(inner.state);
        }
        let link = match self.carrier.open_link(&self.options).await {
            Ok(link) => link,
            Err(DshError::Http {
                status_code,
                message,
                body,
            }) if status_code == 401 || status_code == 403 => {
                self.inner.lock().await.last_error = Some(DshError::Http {
                    status_code,
                    message,
                    body,
                });
                self.refuse().await;
                return;
            }
            Err(DshError::CarrierRefused { code, message }) => {
                self.inner.lock().await.last_error =
                    Some(DshError::CarrierRefused { code, message });
                self.refuse().await;
                return;
            }
            Err(err) => {
                self.inner.lock().await.last_error = Some(err);
                self.schedule_retry().await;
                return;
            }
        };
        let closed = {
            let mut inner = self.inner.lock().await;
            if inner.closed {
                true
            } else {
                inner.link = Some(link.clone());
                false
            }
        };
        if closed {
            link.close(1000, "client closed").await;
            return;
        }
        let this = self.clone();
        
        let link_for_frame = link.clone();
        let on_frame: FrameHandler = Arc::new(move |frame| {
            let this = this.clone();
            let link = link_for_frame.clone();
            tokio::spawn(async move {
                this.on_frame(link, frame).await;
            });
        });
        let this_loss = self.clone();
        let link_for_loss = link.clone();
        let on_lost: LossHandler = Arc::new(move |failure, cause| {
            let this = this_loss.clone();
            let link = link_for_loss.clone();
            tokio::spawn(async move {
                if let Some(cause) = cause {
                    {
                        let mut inner = this.inner.lock().await;
                        inner.last_error = Some(cause);
                    }
                }
                this.handle_loss(link, failure).await;
            });
        });
        link.start(on_frame, on_lost);
        let events_id = uuid_v4();
        {
            let mut inner = self.inner.lock().await;
            if inner.link.as_ref().map(|l| Arc::ptr_eq(l, &link)).unwrap_or(false) {
                inner.events_stream_id = Some(events_id.clone());
            } else {
                return; // lost while starting
            }
        }
        let mut payload = serde_json::Map::new();
        payload.insert("args".into(), Value::Object(serde_json::Map::new()));
        link.open(&events_id, HOST_EVENTS_ENDPOINT, &Value::Object(payload));
        // Ready deadline.
        let this_deadline = self.clone();
        let link_deadline = link.clone();
        let ready_timeout = self.options.ready_timeout;
        tokio::spawn(async move {
            tokio::time::sleep(ready_timeout).await;
            let mut inner = this_deadline.inner.lock().await;
            if inner.link.as_ref().map(|l| Arc::ptr_eq(l, &link_deadline)).unwrap_or(false)
                && inner.generation.is_none()
            {
                inner.last_error = Some(DshError::Transport {
                    message: "Host did not send ready on $events in time".into(),
                    cause: None,
                });
                drop(inner);
                this_deadline
                    .handle_loss(
                        link_deadline.clone(),
                        DshError::CarrierLost("ready timeout".into()),
                    )
                    .await;
                link_deadline.close(4001, "ready timeout").await;
            }
        });
    }

    async fn refuse(&self) {
        let (waiters, pending, err) = {
            let mut inner = self.inner.lock().await;
            inner.running = false;
            if inner.state != ConnectionState::Unauthorized {
                inner.state = ConnectionState::Unauthorized;
                let _ = self.states_tx.send(ConnectionState::Unauthorized);
            }
            let err = inner
                .last_error
                .clone()
                .unwrap_or_else(|| DshError::Closed("refused".into()));
            (
                std::mem::take(&mut inner.ready_waiters),
                std::mem::take(&mut inner.pending_opens),
                err,
            )
        };
        for waiter in waiters {
            let _ = waiter.tx.send(Err(err.clone()));
        }
        for stream in pending {
            stream.fail(err.clone());
        }
    }

    async fn handle_loss(self: &Arc<Self>, link: Arc<dyn MuxLink>, failure: DshError) {
        let (streams, should_retry, pending_waiters) = {
            let mut inner = self.inner.lock().await;
            if !inner
                .link
                .as_ref()
                .map(|l| Arc::ptr_eq(l, &link))
                .unwrap_or(false)
            {
                return;
            }
            inner.link = None;
            inner.events_stream_id = None;
            inner.generation = None;
            inner.pending_requests.clear();
            let streams: Vec<_> = inner.streams.drain().map(|(_, s)| s).collect();
            let should_retry = inner.running && self.options.auto_reconnect && !inner.closed;
            if inner.closed {
                inner.state = ConnectionState::Closed;
            } else if should_retry {
                inner.state = ConnectionState::Reconnecting;
            } else {
                inner.state = ConnectionState::Idle;
            }
            let _ = self.states_tx.send(inner.state);
            let pending_waiters = if should_retry {
                Vec::new()
            } else {
                std::mem::take(&mut inner.ready_waiters)
            };
            let pending_opens = if should_retry {
                Vec::new()
            } else {
                std::mem::take(&mut inner.pending_opens)
            };
            (streams, should_retry, (pending_waiters, pending_opens, failure.clone()))
        };
        for stream in streams {
            stream.fail(failure.clone());
        }
        if should_retry {
            self.schedule_retry().await;
        } else {
            let (waiters, pending, err) = pending_waiters;
            for waiter in waiters {
                let _ = waiter.tx.send(Err(err.clone()));
            }
            for stream in pending {
                stream.fail(err.clone());
            }
        }
    }

    async fn schedule_retry(self: &Arc<Self>) {
        let delay = {
            let mut inner = self.inner.lock().await;
            if inner.closed || !inner.running || !self.options.auto_reconnect {
                let err = inner
                    .last_error
                    .clone()
                    .unwrap_or(DshError::CarrierLost("not connected".into()));
                let waiters = std::mem::take(&mut inner.ready_waiters);
                let pending = std::mem::take(&mut inner.pending_opens);
                if !inner.closed {
                    inner.state = ConnectionState::Idle;
                    let _ = self.states_tx.send(ConnectionState::Idle);
                }
                drop(inner);
                for waiter in waiters {
                    let _ = waiter.tx.send(Err(err.clone()));
                }
                for stream in pending {
                    stream.fail(err.clone());
                }
                return;
            }
            let caps = &self.options.retry_caps;
            let cap = caps[inner.attempt.min(caps.len().saturating_sub(1))];
            inner.attempt += 1;
            inner.state = if inner.ever_connected {
                ConnectionState::Reconnecting
            } else {
                ConnectionState::Connecting
            };
            let _ = self.states_tx.send(inner.state);
            cap.mul_f64(0.5 + rand_fraction() * 0.5)
        };
        tokio::time::sleep(delay).await;
        // `connecting` is still held by the `connect_once` that scheduled
        // this retry, so go straight to `connect_once` rather than
        // `ensure_connecting` (which would see the flag and return).
        {
            let inner = self.inner.lock().await;
            if inner.closed || inner.link.is_some() {
                return;
            }
        }
        self.clone().connect_once().await;
        self.inner.lock().await.connecting = false;
    }

    async fn on_frame(self: &Arc<Self>, link: Arc<dyn MuxLink>, frame: Value) {
        let stream_id = as_string(frame.get("streamId")).unwrap_or("").to_string();
        let is_events = {
            let inner = self.inner.lock().await;
            inner.events_stream_id.as_deref() == Some(stream_id.as_str())
        };
        if is_events {
            self.on_events_frame(link, frame).await;
            return;
        }
        let stream = {
            let inner = self.inner.lock().await;
            inner.streams.get(&stream_id).cloned()
        };
        if let Some(stream) = stream {
            stream.deliver(frame);
        }
    }

    async fn on_events_frame(self: &Arc<Self>, link: Arc<dyn MuxLink>, frame: Value) {
        if as_string(frame.get("type")) != Some("item") {
            let failure = if as_string(frame.get("type")) == Some("error") {
                DshError::Remote(RemoteError::from_json(frame.get("error")))
            } else {
                DshError::CarrierLost("$events ended".into())
            };
            {
                let mut inner = self.inner.lock().await;
                inner.last_error = Some(failure.clone());
            }
            self.handle_loss(
                link.clone(),
                DshError::CarrierLost(format!("$events stream closed: {failure}")),
            )
            .await;
            link.close(4003, "$events closed").await;
            return;
        }
        let Some(value) = frame.get("value").cloned() else {
            return;
        };
        let event = HostEvent::from_frame(&value);
        let already_ready = {
            let inner = self.inner.lock().await;
            inner.generation.is_some()
        };
        if !already_ready {
            let HostEvent::Ready { client_id, home } = event.clone() else {
                // `$events` opened without ready.
                {
                    let mut inner = self.inner.lock().await;
                    inner.last_error = Some(DshError::Protocol(
                        "$events opened without ready".into(),
                    ));
                }
                self.handle_loss(
                    link.clone(),
                    DshError::CarrierLost("protocol failure: $events opened without ready".into()),
                )
                .await;
                link.close(4002, "invalid Remote stream frame").await;
                return;
            };
            let (waiters, pending, generation) = {
                let mut inner = self.inner.lock().await;
                inner.attempt = 0;
                inner.ever_connected = true;
                inner.pending_requests.clear();
                inner.generation_counter += 1;
                let generation = MuxGeneration {
                    number: inner.generation_counter,
                    client_id,
                    home,
                };
                inner.generation = Some(generation.clone());
                inner.state = ConnectionState::Connected;
                let _ = self.states_tx.send(ConnectionState::Connected);
                (
                    std::mem::take(&mut inner.ready_waiters),
                    std::mem::take(&mut inner.pending_opens),
                    generation,
                )
            };
            for waiter in waiters {
                let _ = waiter.tx.send(Ok(generation.clone()));
            }
            let link_now = {
                let inner = self.inner.lock().await;
                inner.link.clone()
            };
            if let Some(link) = link_now {
                for stream in pending {
                    if !stream.is_closed() {
                        let mut inner = self.inner.lock().await;
                        self.send_open_locked(&mut inner, link.clone(), stream);
                    }
                }
            }
            let _ = self.generations_tx.send(generation);
            let _ = self.host_events_tx.send(event);
            return;
        }
        match &event {
            HostEvent::ApprovalRequested { event_id, .. }
            | HostEvent::UserQuestionRequested { event_id, .. } => {
                let mut inner = self.inner.lock().await;
                if !inner.pending_requests.iter().any(|e| event_id_of(e) == Some(event_id)) {
                    inner.pending_requests.push(event.clone());
                }
            }
            HostEvent::Unknown { event_id: Some(id), .. } => {
                let mut inner = self.inner.lock().await;
                if !inner.pending_requests.iter().any(|e| event_id_of(e) == Some(id)) {
                    inner.pending_requests.push(event.clone());
                }
            }
            HostEvent::RequestCancelled { event_id } => {
                let mut inner = self.inner.lock().await;
                inner.pending_requests.retain(|e| event_id_of(e) != Some(event_id));
            }
            _ => {}
        }
        let _ = self.host_events_tx.send(event);
    }
}

fn event_id_of(event: &HostEvent) -> Option<&str> {
    match event {
        HostEvent::RequestCancelled { event_id } => Some(event_id),
        HostEvent::ApprovalRequested { event_id, .. } => Some(event_id),
        HostEvent::UserQuestionRequested { event_id, .. } => Some(event_id),
        HostEvent::Unknown { event_id: Some(id), .. } => Some(id),
        _ => None,
    }
}

fn rand_fraction() -> f64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as f64)
        .unwrap_or(0.0);
    (nanos * 1e-9).fract()
}

/// One logical stream on the mux.
///
/// `items` emits each `item` value, closes on `end`, and fails with
/// [`DshError::Remote`] on an `error` frame or [`DshError::CarrierLost`] when
/// the socket drops. Cancelling the subscription sends `cancel`.
pub struct MuxStream {
    pub stream_id: String,
    pub endpoint: String,
    args: serde_json::Map<String, Value>,
    inner: Mutex<MuxStreamInner>,
    items_tx: tokio::sync::mpsc::UnboundedSender<StreamEvent>,
    receiver_slot: Mutex<Option<tokio::sync::mpsc::UnboundedReceiver<StreamEvent>>>,
}

#[derive(Debug, PartialEq)]
pub enum StreamEvent {
    Item(Value),
    End,
    Error(DshError),
}

struct MuxStreamInner {
    link: Option<Arc<dyn MuxLink>>,
    opened: bool,
    terminal: bool,
    cancelled: bool,
    uplink: Vec<Value>,
}

impl MuxStream {
    fn new(
        _mux: Arc<DshMux>,
        stream_id: String,
        endpoint: String,
        args: serde_json::Map<String, Value>,
    ) -> Self {
        let (items_tx, items_rx) = tokio::sync::mpsc::unbounded_channel();
        MuxStream {
            stream_id,
            endpoint,
            args,
            inner: Mutex::new(MuxStreamInner {
                link: None,
                opened: false,
                terminal: false,
                cancelled: false,
                uplink: Vec::new(),
            }),
            items_tx,
            receiver_slot: Mutex::new(Some(items_rx)),
        }
    }

    /// Subscribe to this stream's downlink. The receiver is created when the
    /// stream is opened; use [`MuxStream::subscribe`] to take it.
    pub fn subscribe(&self) -> tokio::sync::mpsc::UnboundedReceiver<StreamEvent> {
        // The stream owns a single sender created at construction. Taking the
        // receiver is done via a stored slot; see `take_receiver`.
        self.take_receiver()
    }

    fn take_receiver(&self) -> tokio::sync::mpsc::UnboundedReceiver<StreamEvent> {
        // A stream is subscribed exactly once in practice. If the caller
        // subscribes again, hand back a fresh (empty) receiver rather than
        // panicking; the first receiver keeps the live feed.
        let mut slot = self.receiver_slot.lock().unwrap();
        if let Some(rx) = slot.take() {
            rx
        } else {
            let (_tx, rx) = tokio::sync::mpsc::unbounded_channel();
            rx
        }
    }

    pub fn is_closed(&self) -> bool {
        let inner = self.inner.lock().unwrap();
        inner.terminal || inner.cancelled
    }

    /// Queues one uplink item; errors when the stream is closed.
    pub fn send(&self, value: Value) -> DshResult<()> {
        let mut inner = self.inner.lock().unwrap();
        if inner.terminal || inner.cancelled {
            return Err(DshError::Closed(format!("stream {} is closed", self.endpoint)));
        }
        inner.uplink.push(serde_json::json!({
            "type": "item",
            "streamId": self.stream_id,
            "value": value,
        }));
        self.flush_uplink_locked(&mut inner);
        Ok(())
    }

    /// Half-closes the uplink (a no-op when the stream is closed).
    pub fn end_uplink(&self) {
        let mut inner = self.inner.lock().unwrap();
        if inner.terminal || inner.cancelled {
            return;
        }
        inner.uplink.push(serde_json::json!({
            "type": "end",
            "streamId": self.stream_id,
        }));
        self.flush_uplink_locked(&mut inner);
    }

    /// Stops the stream: sends `cancel` unless the Host already finished it.
    pub async fn cancel(&self) {
        let link = {
            let mut inner = self.inner.lock().unwrap();
            if inner.terminal || inner.cancelled {
                return;
            }
            inner.cancelled = true;
            inner.link.clone()
        };
        if let Some(link) = link {
            link.cancel(&self.stream_id);
        }
    }

    fn mark_opened(&self, link: Arc<dyn MuxLink>) {
        let mut inner = self.inner.lock().unwrap();
        inner.link = Some(link);
        inner.opened = true;
    }

    fn flush_uplink(&self) {
        let mut inner = self.inner.lock().unwrap();
        self.flush_uplink_locked(&mut inner);
    }

    fn flush_uplink_locked(&self, inner: &mut MuxStreamInner) {
        if !inner.opened {
            return;
        }
        let Some(link) = inner.link.clone() else { return };
        let pending = std::mem::take(&mut inner.uplink);
        for frame in pending {
            if as_string(frame.get("type")) == Some("item") {
                if let Some(value) = frame.get("value") {
                    link.send_item(&self.stream_id, value);
                }
            } else {
                link.end_uplink(&self.stream_id);
            }
        }
    }

    fn deliver(&self, frame: Value) {
        let mut inner = self.inner.lock().unwrap();
        if inner.terminal || inner.cancelled {
            return;
        }
        match as_string(frame.get("type")) {
            Some("item") => {
                let value = frame.get("value").cloned().unwrap_or(Value::Null);
                let _ = self.items_tx.send(StreamEvent::Item(value));
            }
            Some("end") => {
                inner.terminal = true;
                let _ = self.items_tx.send(StreamEvent::End);
            }
            Some("error") => {
                inner.terminal = true;
                let _ = self.items_tx.send(StreamEvent::Error(DshError::Remote(
                    RemoteError::from_json(frame.get("error")),
                )));
            }
            _ => {}
        }
    }

    fn fail(&self, error: DshError) {
        let mut inner = self.inner.lock().unwrap();
        if inner.terminal || inner.cancelled {
            return;
        }
        inner.terminal = true;
        let _ = self.items_tx.send(StreamEvent::Error(error));
    }
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<DshMux>();
    assert_send_sync::<MuxStream>();
    assert_send_sync::<MuxInner>();
    assert_send_sync::<ReadyWaiter>();
    assert_send_sync::<MuxGeneration>();
    assert_send_sync::<ConnectionState>();
    assert_send_sync::<MuxOptions>();
    assert_send_sync::<DshError>();
    assert_send_sync::<HostEvent>();
};
