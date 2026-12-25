//! Socket traffic does not renew authorization. Only a matching, timely
//! ack confirms the ticket. Both elapsed and wall time bound background
//! suspension. Ported from `packages/dsh_remote`'s
//! `transport/control_lease.dart`.
//!
//! `start`/`ack` set the deadline; `stop`/expiry retire it. A new tunnel
//! creates a new lease, never reuses this ticket or its request sequence.

use crate::control::CONTROL_LEASE_MS;
use serde_json::{Map, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const RENEW_INTERVAL_MS: i64 = 25_000;
const ACK_TIMEOUT_MS: i64 = 30_000;

struct LeaseInner {
    active: bool,
    confirmed: bool,
    awaiting_control: bool,
    sequence: u64,
    deadline_mono: i64,
    deadline_wall: i64,
    last_request: Option<i64>,
    sent: Option<SentRequest>,
    ticket: String,
}

#[derive(Debug, Clone)]
struct SentRequest {
    id: String,
    mono: i64,
    wall: i64,
}

pub struct ControlLease {
    connection_id: String,
    inner: Mutex<LeaseInner>,
    request: Arc<dyn Fn(Map<String, Value>) -> bool + Send + Sync>,
    expired: Arc<dyn Fn() + Send + Sync>,
    monotonic: Arc<dyn Fn() -> i64 + Send + Sync>,
    wall_clock: Arc<dyn Fn() -> i64 + Send + Sync>,
    stopped: AtomicBool,
    task_handle: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl ControlLease {
    pub fn new(
        connection_id: String,
        ticket: String,
        request: Arc<dyn Fn(Map<String, Value>) -> bool + Send + Sync>,
        expired: Arc<dyn Fn() + Send + Sync>,
    ) -> Arc<Self> {
        Arc::new(ControlLease {
            connection_id,
            inner: Mutex::new(LeaseInner {
                active: false,
                confirmed: false,
                awaiting_control: false,
                sequence: 0,
                deadline_mono: 0,
                deadline_wall: 0,
                last_request: None,
                sent: None,
                ticket,
            }),
            request,
            expired,
            monotonic: Arc::new(|| {
                static BASE: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
                BASE.get_or_init(Instant::now).elapsed().as_millis() as i64
            }),
            wall_clock: Arc::new(|| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_millis() as i64)
                    .unwrap_or(0)
            }),
            stopped: AtomicBool::new(false),
            task_handle: Mutex::new(None),
        })
    }

    fn mono_now(&self) -> i64 {
        (self.monotonic)()
    }

    fn wall_now(&self) -> i64 {
        (self.wall_clock)()
    }

    pub fn start(self: &Arc<Self>) {
        let mono = self.mono_now();
        let wall = self.wall_now();
        {
            let mut inner = self.inner.lock().unwrap();
            inner.active = true;
            inner.awaiting_control = false;
            inner.deadline_mono = mono + CONTROL_LEASE_MS;
            inner.deadline_wall = wall + CONTROL_LEASE_MS;
        }
        self.tick(true);
        self.spawn_scheduler();
    }

    fn spawn_scheduler(self: &Arc<Self>) {
        let this = self.clone();
        let handle = tokio::spawn(async move {
            loop {
                let delay = this.next_delay();
                let Some(delay) = delay else {
                    return;
                };
                tokio::time::sleep(delay).await;
                if this.stopped.load(Ordering::SeqCst) {
                    return;
                }
                this.tick(false);
            }
        });
        *self.task_handle.lock().unwrap() = Some(handle);
    }

    fn next_delay(&self) -> Option<Duration> {
        let inner = self.inner.lock().unwrap();
        if !inner.active {
            return None;
        }
        let mono = self.mono_now();
        let wall = self.wall_now();
        let mut delay_ms = (inner.deadline_mono - mono).min(inner.deadline_wall - wall);
        if let Some(sent) = &inner.sent {
            let sent_timeout_ms = ((sent.mono + ACK_TIMEOUT_MS) - mono)
                .min((sent.wall + ACK_TIMEOUT_MS) - wall);
            let renew_ms = inner
                .last_request
                .map(|last| (last + RENEW_INTERVAL_MS) - mono)
                .unwrap_or(0);
            delay_ms = delay_ms.min(sent_timeout_ms.max(renew_ms));
        } else if !inner.awaiting_control {
            let renew_ms = inner
                .last_request
                .map(|last| (last + RENEW_INTERVAL_MS) - mono)
                .unwrap_or(0);
            delay_ms = delay_ms.min(renew_ms);
        }
        Some(Duration::from_millis(delay_ms.max(1) as u64))
    }

    pub fn is_valid(&self) -> bool {
        let mut inner = self.inner.lock().unwrap();
        if !inner.active {
            return false;
        }
        if self.mono_now() >= inner.deadline_mono || self.wall_now() >= inner.deadline_wall {
            inner.active = false;
            drop(inner);
            (self.expired)();
            return false;
        }
        true
    }

    pub fn can_detach(&self) -> bool {
        self.inner.lock().unwrap().confirmed && self.is_valid()
    }

    pub fn recovery_ticket(&self) -> Option<String> {
        if self.can_detach() {
            Some(self.inner.lock().unwrap().ticket.clone())
        } else {
            None
        }
    }

    /// Losing a socket retires its outstanding request, not the authorization
    /// deadline. Recovery hello must finish before another request can be sent.
    pub fn control_lost(&self) {
        let mut inner = self.inner.lock().unwrap();
        inner.sent = None;
        inner.awaiting_control = true;
    }

    pub fn tick(&self, force: bool) {
        if !self.is_valid() {
            return;
        }
        let mono = self.mono_now();
        let wall = self.wall_now();
        let mut inner = self.inner.lock().unwrap();
        if let Some(sent) = &inner.sent {
            if mono - sent.mono < ACK_TIMEOUT_MS && wall - sent.wall < ACK_TIMEOUT_MS {
                return;
            }
        }
        if !force
            && (inner.awaiting_control
                || inner
                    .last_request
                    .is_some_and(|last| mono - last < RENEW_INTERVAL_MS))
        {
            return;
        }
        inner.sequence += 1;
        let request = SentRequest {
            id: inner.sequence.to_string(),
            mono,
            wall,
        };
        inner.sent = Some(request.clone());
        let mut payload = Map::new();
        payload.insert("connectionId".into(), Value::String(self.connection_id.clone()));
        payload.insert("requestId".into(), Value::String(request.id.clone()));
        payload.insert("ticket".into(), Value::String(inner.ticket.clone()));
        drop(inner);
        if (self.request)(payload) {
            let mut inner = self.inner.lock().unwrap();
            inner.last_request = Some(mono);
            inner.awaiting_control = false;
        } else {
            let mut inner = self.inner.lock().unwrap();
            inner.sent = None;
            inner.awaiting_control = true;
        }
    }

    /// Returns true only if this ack reauthorized this exact tunnel. Late
    /// acks cannot extend a lease from their arrival time.
    pub fn acknowledge(&self, ack: &Map<String, Value>) -> bool {
        if !self.is_valid() {
            return false;
        }
        let mut inner = self.inner.lock().unwrap();
        if ack.get("connectionId").and_then(Value::as_str) != Some(self.connection_id.as_str()) {
            return false;
        }
        let Some(sent) = inner.sent.clone() else {
            return false;
        };
        if ack.get("requestId").and_then(Value::as_str) != Some(sent.id.as_str()) {
            return false;
        }
        if self.mono_now() - sent.mono >= ACK_TIMEOUT_MS
            || self.wall_now() - sent.wall >= ACK_TIMEOUT_MS
        {
            return false;
        }
        let Some(ticket) = ack.get("ticket").and_then(Value::as_str) else {
            return false;
        };
        let Some(lease_ms) = ack.get("leaseMs").and_then(Value::as_i64) else {
            return false;
        };
        inner.sent = None;
        inner.awaiting_control = false;
        inner.ticket = ticket.to_string();
        inner.confirmed = true;
        inner.deadline_mono = sent.mono + lease_ms;
        inner.deadline_wall = sent.wall + lease_ms;
        true
    }

    pub fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        let mut inner = self.inner.lock().unwrap();
        inner.active = false;
        inner.sent = None;
        if let Some(handle) = self.task_handle.lock().unwrap().take() {
            handle.abort();
        }
    }
}
