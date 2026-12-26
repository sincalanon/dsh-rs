//! Sessions read as feeds over this channel's link to the Host (`HiveNode`).
//! What was read stays here, so coming back after a dropped socket brings
//! only what was missed, and a slow line is sent what still matters.
//! Ported from `packages/dsh_client`'s `agent_backends_feeds.dart`.

use crate::agent_backends::{
    AgentAttachment, AgentChannelPush, AgentSessionCost, AgentTurnTarget,
};
use crate::hive::{FeedChange, FeedPosition, FeedSubscription, HiveLink, HiveNode};
use crate::hive_feed::{feed_entry_body, feed_entry_notes, feed_entry_pos, new_hive_id, Feed};
use dsh_core::error::{DshError, DshResult};
use dsh_core::json::{as_int, as_string};
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const KEEP: usize = 4; // sessions left behind, in case they are opened again

pub struct AgentFeeds {
    node: Arc<HiveNode>,
    link: Mutex<Option<Arc<HiveLink>>>,
    link_epoch: std::sync::atomic::AtomicI64,
    host: Mutex<Option<String>>,
    early: Mutex<Vec<Vec<Value>>>,
    sessions: Mutex<HashMap<String, Arc<SessionFeed>>>,
    push: Arc<dyn Fn(AgentChannelPush) + Send + Sync>,
}

impl AgentFeeds {
    pub fn new(push: Arc<dyn Fn(AgentChannelPush) + Send + Sync>, node: Option<Arc<HiveNode>>) -> Arc<Self> {
        let node = node.unwrap_or_else(|| HiveNode::new(new_hive_id(), None, None, None, None));
        Arc::new(AgentFeeds {
            node,
            link: Mutex::new(None),
            link_epoch: std::sync::atomic::AtomicI64::new(0),
            host: Mutex::new(None),
            early: Mutex::new(Vec::new()),
            sessions: Mutex::new(HashMap::new()),
            push,
        })
    }

    pub fn node(&self) -> &Arc<HiveNode> {
        &self.node
    }

    pub fn is_linked(&self) -> bool {
        self.link.lock().unwrap().is_some()
    }

    pub fn host(&self) -> Option<String> {
        self.host.lock().unwrap().clone()
    }

    pub fn linked(&self, host: &str, write: Arc<dyn Fn(Vec<Value>) + Send + Sync>) {
        *self.host.lock().unwrap() = Some(host.to_string());
        let epoch = self.link_epoch.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        let link = self.node.link(host, write);
        if self.link_epoch.load(std::sync::atomic::Ordering::SeqCst) != epoch {
            link.down();
            return;
        }
        *self.link.lock().unwrap() = Some(link.clone());
        let early: Vec<Vec<Value>> = std::mem::take(&mut *self.early.lock().unwrap());
        for frame in early {
            if self.link_epoch.load(std::sync::atomic::Ordering::SeqCst) != epoch {
                break;
            }
            link.receive(&frame);
        }
    }

    pub fn receive(&self, frame: &[Value]) {
        let link = self.link.lock().unwrap().clone();
        match link {
            Some(link) => link.receive(frame),
            None => self.early.lock().unwrap().push(frame.to_vec()),
        }
    }

    pub fn down(&self) {
        self.link_epoch.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.early.lock().unwrap().clear();
        let link = self.link.lock().unwrap().take();
        if let Some(link) = link {
            link.down();
        }
        let sessions: Vec<_> = self.sessions.lock().unwrap().values().cloned().collect();
        for session in sessions {
            session.pause();
        }
    }

    /// `view` is the Host's answer to `attach` or `open`: all but the events.
    pub async fn follow(&self, view: &Map<String, Value>, timeout: Duration) -> DshResult<AgentAttachment> {
        let key = as_string(view.get("key")).unwrap_or("").to_string();
        let feed = as_string(view.get("feed")).unwrap_or("").to_string();
        let mut sessions = self.sessions.lock().unwrap();
        let existing = sessions.remove(&key);
        let session = match existing {
            Some(session) if session.feed() == feed => session,
            _ => {
                if let Some(session) = existing {
                    session.leave();
                }
                let session = SessionFeed::new(self.node.clone(), key.clone(), feed, self.push.clone());
                sessions.insert(key.clone(), session.clone());
                session
            }
        };
        let stale: Vec<String> = sessions
            .values()
            .filter(|s| !s.followed())
            .take(sessions.len().saturating_sub(KEEP))
            .map(|s| s.key.clone())
            .collect();
        for key in stale {
            sessions.remove(&key);
        }
        drop(sessions);
        session.follow().await?;
        Ok(session.attachment(view))
    }

    pub fn leave(&self, key: &str) {
        if let Some(session) = self.sessions.lock().unwrap().get(key) {
            session.leave();
        }
    }

    pub fn dispose(&self) {
        let sessions: Vec<_> = self.sessions.lock().unwrap().values().cloned().collect();
        for session in sessions {
            session.leave();
        }
        self.sessions.lock().unwrap().clear();
        if let Some(link) = self.link.lock().unwrap().take() {
            link.down();
        }
    }
}

struct SessionFeed {
    self_weak: std::sync::OnceLock<std::sync::Weak<Self>>,
    node: Arc<HiveNode>,
    key: String,
    feed: String,
    push: Arc<dyn Fn(AgentChannelPush) + Send + Sync>,
    copy: Mutex<Feed>,
    sub: Mutex<Option<Arc<FeedSubscription>>>,
    ready: Mutex<Option<tokio::sync::oneshot::Sender<DshResult<()>>>>,
    aim: Mutex<Option<i64>>,
    told: Mutex<Option<i64>>,
    reset_pending: Mutex<bool>,
    state: Mutex<Option<Map<String, Value>>>,
}

impl SessionFeed {
    fn new(
        node: Arc<HiveNode>,
        key: String,
        feed: String,
        push: Arc<dyn Fn(AgentChannelPush) + Send + Sync>,
    ) -> Arc<Self> {
        let session = Arc::new(SessionFeed {
            self_weak: std::sync::OnceLock::new(),
            node,
            key,
            feed,
            push,
            copy: Mutex::new(Feed::new(Some(String::new()), Some(20001))),
            sub: Mutex::new(None),
            ready: Mutex::new(None),
            aim: Mutex::new(None),
            told: Mutex::new(None),
            reset_pending: Mutex::new(false),
            state: Mutex::new(None),
        });
        let _ = session.self_weak.set(Arc::downgrade(&session));
        session
    }

    fn feed(&self) -> &str {
        &self.feed
    }

    fn followed(&self) -> bool {
        self.sub.lock().unwrap().is_some()
    }

    /// Completes once everything up to the Host's answer is here.
    async fn follow(&self) -> DshResult<()> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        {
            let mut ready = self.ready.lock().unwrap();
            if ready.is_none() {
                *ready = Some(tx);
            } else {
                // Already waiting; use a fresh receiver via a second channel.
                drop(ready);
                return Ok(());
            }
        }
        let from = {
            let copy = self.copy.lock().unwrap();
            FeedPosition::new(
                if copy.epoch.is_empty() {
                    None
                } else {
                    Some(copy.epoch.clone())
                },
                copy.head,
                None,
            )
        };
        if self.sub.lock().unwrap().is_none() {
            let this = self.clone_arc();
            let on_entries: Arc<dyn Fn(Vec<Value>, FeedChange) + Send + Sync> =
                Arc::new(move |entries, change| this.take(entries, change));
            let sub = self.node.subscribe(&self.feed, from, on_entries, None);
            *self.sub.lock().unwrap() = Some(sub);
        }
        self.settle();
        match tokio::time::timeout(Duration::from_secs(90), rx).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(DshError::Transport {
                message: "agent session did not answer".into(),
                cause: None,
            }),
            Err(_) => Err(DshError::Transport {
                message: "agent session did not answer".into(),
                cause: None,
            }),
        }
    }

    /// The link went away: the subscription goes on where it was once there
    /// is another, but says nothing until somebody attaches again.
    fn pause(&self) {
        *self.told.lock().unwrap() = None;
        *self.aim.lock().unwrap() = None;
        *self.reset_pending.lock().unwrap() = false;
        if let Some(tx) = self.ready.lock().unwrap().take() {
            let _ = tx.send(Err(DshError::Transport {
                message: "agent channel dropped".into(),
                cause: None,
            }));
        }
    }

    fn leave(&self) {
        self.pause();
        if let Some(sub) = self.sub.lock().unwrap().take() {
            sub.close();
        }
    }

    fn take(&self, entries: Vec<Value>, change: FeedChange) {
        if change.reset {
            self.copy.lock().unwrap().restart(&change.epoch, change.floor.unwrap_or(0));
            *self.state.lock().unwrap() = None;
            if self.told.lock().unwrap().is_none() {
                *self.reset_pending.lock().unwrap() = true;
            }
        }
        self.copy.lock().unwrap().accept(&entries);
        if self.aim.lock().unwrap().is_none() {
            *self.aim.lock().unwrap() = change.head;
        }
        for entry in &entries {
            if let Some(event) = feed_entry_body(entry).and_then(|v| v.as_object()) {
                if event.get("type").and_then(Value::as_str) == Some("host.state") {
                    *self.state.lock().unwrap() = Some(event.clone());
                }
            }
        }
        self.settle();
        if self.told.lock().unwrap().is_some() {
            self.tell(change.reset);
        }
    }

    fn settle(&self) {
        let aim = *self.aim.lock().unwrap();
        let head = self.copy.lock().unwrap().head;
        if aim.is_some_and(|aim| head >= aim) {
            if let Some(tx) = self.ready.lock().unwrap().take() {
                let _ = tx.send(Ok(()));
            }
        }
    }

    fn gone(&self) {
        let gone = DshError::Remote(dsh_core::error::RemoteError {
            code: "agent-backends/not-live".into(),
            message: "this session is no longer running on the Host".into(),
            details: Default::default(),
        });
        if let Some(tx) = self.ready.lock().unwrap().take() {
            let _ = tx.send(Err(gone));
        }
        if self.told.lock().unwrap().is_some() {
            (self.push)(AgentChannelPush::Closed {
                key: self.key.clone(),
                reason: "ended".into(),
            });
        }
        *self.told.lock().unwrap() = None;
        if let Some(sub) = self.sub.lock().unwrap().take() {
            sub.close();
        }
    }

    fn events_after(&self, pos: i64) -> Vec<Map<String, Value>> {
        self.copy
            .lock()
            .unwrap()
            .after(pos, None)
            .iter()
            .filter_map(|entry| feed_entry_body(entry).and_then(|v| v.as_object()))
            .filter(|event| !event.get("type").and_then(Value::as_str).unwrap_or("").starts_with("host."))
            .cloned()
            .collect()
    }

    fn attachment(&self, view: &Map<String, Value>) -> AgentAttachment {
        // Seed state from the attach view when a trimmed feed predates
        // `host.state` so subsequent delta pushes keep the active turn
        // target for cancel.
        if self.state.lock().unwrap().is_none() {
            let mut state = Map::new();
            for key in ["instanceId", "activeTurn", "cost"] {
                if let Some(value) = view.get(key) {
                    state.insert(key.into(), value.clone());
                }
            }
            *self.state.lock().unwrap() = Some(state);
        }
        let at = self.copy.lock().unwrap().head;
        *self.reset_pending.lock().unwrap() = false;
        let reset = *self.reset_pending.lock().unwrap();
        let this = self.clone_arc();
        tokio::spawn(async move {
            if this.sub.lock().unwrap().is_some() && this.aim.lock().unwrap().is_some() {
                *this.told.lock().unwrap() = Some(at);
                this.tell(reset);
            }
        });
        let mut merged = view.clone();
        if let Some(state) = self.state.lock().unwrap().clone() {
            for (key, value) in state {
                merged.insert(key, value);
            }
        }
        let events = self.events_after(0);
        let mut attachment_map = merged;
        attachment_map.insert(
            "events".into(),
            Value::Array(events.iter().map(|e| Value::Object(e.clone())).collect()),
        );
        AgentAttachment::from_json(&Value::Object(attachment_map)).unwrap_or_else(|| AgentAttachment {
            session: crate::agent_backends::AgentLiveSession {
                key: self.key.clone(),
                backend_id: String::new(),
                session_id: String::new(),
                cwd: String::new(),
                status: "idle".into(),
                model: None,
                title: None,
                turn: None,
                cost: None,
                started_at_ms: None,
                last_active_ms: None,
                clients: None,
            },
            capabilities: crate::agent_backends::AgentSessionCapabilities::from_json(None),
            events: vec![],
        })
    }

    fn tell(&self, reset: bool) {
        let told = *self.told.lock().unwrap();
        let from = if reset {
            0
        } else {
            match told {
                Some(told) => told,
                None => return,
            }
        };
        let head = self.copy.lock().unwrap().head;
        if !reset && from >= head {
            return;
        }
        let closed = self
            .copy
            .lock()
            .unwrap()
            .after(from, None)
            .iter()
            .filter_map(|entry| feed_entry_body(entry).and_then(|v| v.as_object()))
            .find(|event| event.get("type").and_then(Value::as_str) == Some("host.closed"))
            .cloned();
        *self.told.lock().unwrap() = Some(head);
        let state = self.state.lock().unwrap().clone().unwrap_or_default();
        let turn = {
            let instance_id = as_string(state.get("instanceId"));
            let token = state
                .get("activeTurn")
                .and_then(|v| v.as_object())
                .and_then(|m| as_int(m.get("turnToken")));
            match (instance_id, token) {
                (Some(instance_id), Some(turn_token)) => Some(AgentTurnTarget {
                    instance_id: instance_id.to_string(),
                    turn_token,
                }),
                _ => None,
            }
        };
        let cost = AgentSessionCost::from_json(state.get("cost"));
        (self.push)(AgentChannelPush::Events {
            key: self.key.clone(),
            events: self.events_after(from),
            turn,
            cost,
        });
        if let Some(closed) = closed {
            let reason = as_string(closed.get("reason")).unwrap_or("closed").to_string();
            (self.push)(AgentChannelPush::Closed {
                key: self.key.clone(),
                reason,
            });
            self.leave();
        }
    }

    fn clone_arc(&self) -> Arc<Self> {
        self.self_weak
            .get()
            .and_then(std::sync::Weak::upgrade)
            .expect("SessionFeed used after Arc drop")
    }
}
