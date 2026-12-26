//! A node: its own feeds, copies of others' feeds, and links to neighbours.
//! The Host's copy of this file is `lib/hive/node.js`, which also says why
//! each rule is there; the two are held together by
//! `test/fixtures/hive_conformance.json`.
//!
//! Five frames, the same on every link:
//! * `['node', id, seq, links, boot]`: a node's own card; passed on when newer
//! * `['open', ch, feed, {epoch, after, mark, done}]`: read `node/name` from a position
//! * `['data', ch, entries, {head, epoch, floor}?]`: entries. The first answer
//!   names the head, so the reader knows when it is up to date; an epoch means
//!   "start over, from floor"; null instead of entries: there is no such feed
//! * `['ack', ch, epoch, done]`: done with everything up to here
//! * `['close', ch]`: no longer reading
//!
//! Ported from `packages/dsh_client`'s `hive/node.dart`. The journal
//! recovery (`_recover`/`atOnce`) is ported; the `_Reader` flow-control
//! pump keeps the same `_chunk`/`_budget` AIMD rules.

use crate::hive_feed::{feed_entry_notes, feed_entry_pos, feed_entry_size, new_hive_id, Feed};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// What may be under way on a link follows the link: as much as it carries
/// without making whatever comes next wait longer than `DELAY`.
const CHUNK: usize = 16 * 1024;
const DELAY_MS: i64 = 150;
const LEAST: i64 = 2 * 1024;
const MOST: i64 = 1024 * 1024;
const MESSAGES: i64 = 64 * 1024;

/// A node out of reach this long is no longer told about.
const FORGET_MS: i64 = 10 * 60 * 1000;

fn split_feed(feed: &str) -> (&str, &str) {
    match feed.find('/') {
        Some(i) => (&feed[..i], &feed[i + 1..]),
        None => (feed, ""),
    }
}

/// Where reading a feed goes on. `done` trails `after` only at a relay: it
/// has received more than the addressee has stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeedPosition {
    pub epoch: Option<String>,
    pub after: i64,
    pub mark: Option<String>,
    pub done: i64,
}

impl FeedPosition {
    pub fn new(epoch: Option<String>, after: i64, mark: Option<String>) -> Self {
        FeedPosition {
            epoch,
            after,
            mark,
            done: after,
        }
    }

    pub fn from_json(json: Option<&Value>) -> Self {
        let map = json.and_then(|v| v.as_object());
        FeedPosition {
            epoch: map.and_then(|m| m.get("epoch")).and_then(Value::as_str).map(str::to_string),
            after: map.and_then(|m| m.get("after")).and_then(Value::as_i64).unwrap_or(0),
            mark: map.and_then(|m| m.get("mark")).and_then(Value::as_str).map(str::to_string),
            done: map.and_then(|m| m.get("done")).and_then(Value::as_i64).unwrap_or(0),
        }
    }

    pub fn to_json(&self) -> Map<String, Value> {
        let mut map = Map::new();
        if let Some(epoch) = &self.epoch {
            map.insert("epoch".into(), Value::String(epoch.clone()));
            map.insert("after".into(), Value::Number(self.after.into()));
            if let Some(mark) = &self.mark {
                map.insert("mark".into(), Value::String(mark.clone()));
            }
            map.insert("done".into(), Value::Number(self.done.into()));
        }
        map
    }
}

/// What came with a batch of entries. `head`: where the feed stood at the
/// first answer. `reset`: start over, these are the first entries after
/// `floor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeedChange {
    pub reset: bool,
    pub epoch: String,
    pub floor: Option<i64>,
    pub head: Option<i64>,
}

pub struct FeedSubscription {
    node: Arc<HiveNode>,
    pub feed: String,
    on_entries: Arc<dyn Fn(Vec<Value>, FeedChange) + Send + Sync>,
    on_gone: Option<Arc<dyn Fn() + Send + Sync>>,
    relay: bool,
    state: Mutex<SubscriptionState>,
}

struct SubscriptionState {
    epoch: Option<String>,
    after: i64,
    mark: Option<String>,
    done: i64,
    link: Option<Arc<HiveLink>>,
    ch: i64,
}

impl FeedSubscription {
    pub fn position(&self) -> FeedPosition {
        let state = self.state.lock().unwrap();
        FeedPosition {
            epoch: state.epoch.clone(),
            after: state.after,
            mark: state.mark.clone(),
            done: state.done,
        }
    }

    pub fn routed(&self) -> bool {
        self.state.lock().unwrap().link.is_some()
    }

    pub fn close(self: &Arc<Self>) {
        self.node.leave(self);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeCard {
    pub seq: i64,
    pub links: Vec<String>,
    pub boot: String,
}

struct Reader {
    link: Arc<HiveLink>,
    ch: i64,
    feed: Arc<Mutex<Feed>>,
    copy: Option<Arc<Mutex<CopyState>>>,
    epoch: Option<String>,
    pos: i64,
    done: i64,
    first: bool,
    over: bool,
    rank: i64,
    inflight: Vec<(i64, usize, i64)>,
    flight: i64,
    turn: i64,
}

struct CopyState {
    name: String,
    feed: Arc<Mutex<Feed>>,
    readers: Vec<Arc<Mutex<Reader>>>,
    sub: Option<Arc<FeedSubscription>>,
    head: Option<i64>,
}

pub struct HiveLink {
    node: Arc<HiveNode>,
    pub peer: String,
    write: Arc<dyn Fn(Vec<Value>) + Send + Sync>,
    up: AtomicBool,
    last_ch: std::sync::atomic::AtomicI64,
    turns: std::sync::atomic::AtomicI64,
    flight: std::sync::atomic::AtomicI64,
    pumping: AtomicBool,
    budget: std::sync::atomic::AtomicU64,
    quickest: std::sync::atomic::AtomicU64,
    reading: Mutex<HashMap<i64, Arc<FeedSubscription>>>,
    serving: Mutex<HashMap<i64, Arc<Mutex<Reader>>>>,
}

impl HiveLink {
    fn post(&self, frame: Vec<Value>) {
        if self.up.load(Ordering::SeqCst) {
            (self.write)(frame);
        }
    }

    pub fn receive(self: &Arc<Self>, frame: &[Value]) {
        if self.up.load(Ordering::SeqCst) {
            self.node.receive(self, frame);
        }
    }

    pub fn down(&self) {
        if !self.up.swap(false, Ordering::SeqCst) {
            return;
        }
        self.node.remove_link(&self.peer, self);
        for reader in self.serving.lock().unwrap().values().cloned().collect::<Vec<_>>() {
            self.node.stop_serving(&reader);
        }
        self.node.introduce(0);
    }
}

pub struct HiveNode {
    pub id: String,
    journal: Mutex<Vec<Vec<Map<String, Value>>>>,
    may: Arc<dyn Fn(&str, &str) -> bool + Send + Sync>,
    on_message: Option<Arc<dyn Fn(&str, &Value) -> Option<Value> + Send + Sync>>,
    on_nodes: Option<Arc<dyn Fn(&HashMap<String, NodeCard>) + Send + Sync>>,
    on_rival: Option<Arc<dyn Fn() + Send + Sync>>,
    boot: String,
    rival: Mutex<Option<String>>,
    retired: AtomicBool,
    feeds: Mutex<HashMap<String, Arc<Mutex<Feed>>>>,
    links: Mutex<HashMap<String, Arc<HiveLink>>>,
    cards: Mutex<HashMap<String, NodeCard>>,
    copies: Mutex<HashMap<String, Arc<Mutex<CopyState>>>>,
    subscriptions: Mutex<HashSet<usize>>,
    subscription_ids: Mutex<HashMap<usize, Arc<FeedSubscription>>>,
    taken: Mutex<HashMap<String, (FeedPosition, HashMap<String, i64>)>>,
    writing: Mutex<Option<Vec<Map<String, Value>>>>,
    start: Instant,
    self_weak: std::sync::OnceLock<std::sync::Weak<Self>>,
}

impl HiveNode {
    pub fn new(
        id: String,
        may: Option<Arc<dyn Fn(&str, &str) -> bool + Send + Sync>>,
        on_message: Option<Arc<dyn Fn(&str, &Value) -> Option<Value> + Send + Sync>>,
        on_nodes: Option<Arc<dyn Fn(&HashMap<String, NodeCard>) + Send + Sync>>,
        on_rival: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Arc<Self> {
        let node = Arc::new(HiveNode {
            id,
            journal: Mutex::new(Vec::new()),
            self_weak: std::sync::OnceLock::new(),
            may: may.unwrap_or_else(|| Arc::new(|_, _| true)),
            on_message,
            on_nodes,
            on_rival,
            boot: new_hive_id(),
            rival: Mutex::new(None),
            retired: AtomicBool::new(false),
            feeds: Mutex::new(HashMap::new()),
            links: Mutex::new(HashMap::new()),
            cards: Mutex::new(HashMap::new()),
            copies: Mutex::new(HashMap::new()),
            subscriptions: Mutex::new(HashSet::new()),
            subscription_ids: Mutex::new(HashMap::new()),
            taken: Mutex::new(HashMap::new()),
            writing: Mutex::new(None),
            start: Instant::now(),
        });
        let _ = node.self_weak.set(Arc::downgrade(&node));
        node.recover();
        node.introduce(0);
        node
    }

    fn now_ms(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0)
    }

    fn elapsed_ms(&self) -> i64 {
        self.start.elapsed().as_millis() as i64
    }

    pub fn links(&self) -> Vec<(String, Arc<HiveLink>)> {
        self.links.lock().unwrap().iter().map(|(k, v)| (k.clone(), v.clone())).collect()
    }

    pub fn feed(&self, name: &str, epoch: Option<String>, max_entries: Option<usize>) -> Arc<Mutex<Feed>> {
        let mut feeds = self.feeds.lock().unwrap();
        if let Some(feed) = feeds.get(name) {
            return feed.clone();
        }
        let feed = Arc::new(Mutex::new(Feed::new(epoch, max_entries)));
        feeds.insert(name.to_string(), feed.clone());
        feed
    }

    /// Appends to a feed of this node's that is kept on disk.
    pub fn append(&self, name: &str, body: &Value, notes: Option<&Map<String, Value>>) -> i64 {
        let feed = self.feed(name, None, None);
        let mut marked = notes.cloned().unwrap_or_default();
        marked.insert("b".into(), Value::String(self.boot.clone()));
        self.record(&json!({
            "feed": name,
            "epoch": feed.lock().unwrap().epoch.clone(),
            "body": body,
            "notes": Value::Object(marked.clone()),
        }));
        let mut feed = feed.lock().unwrap();
        feed.append(body, Some(&marked))
    }

    fn record(&self, row: &Value) {
        let Some(row) = row.as_object() else {
            return;
        };
        if let Some(writing) = self.writing.lock().unwrap().as_mut() {
            writing.push(row.clone());
        } else {
            self.journal.lock().unwrap().push(vec![row.clone()]);
        }
    }

    /// Everything `run` writes is stored together, or nothing of it.
    pub fn at_once<F: FnOnce()>(&self, run: F) {
        if self.writing.lock().unwrap().is_some() {
            run();
            return;
        }
        *self.writing.lock().unwrap() = Some(Vec::new());
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(run));
        let rows = self.writing.lock().unwrap().take().unwrap_or_default();
        if !rows.is_empty() {
            self.journal.lock().unwrap().push(rows);
        }
        if let Err(payload) = result {
            std::panic::resume_unwind(payload);
        }
    }

    fn recover(&self) {
        let journal = self.journal.lock().unwrap().clone();
        let mut open: HashMap<String, (String, i64, Value, Map<String, Value>)> = HashMap::new();
        for rows in &journal {
            for row in rows {
                let notes = row.get("notes").and_then(|v| v.as_object()).cloned().unwrap_or_default();
                let pos = row.get("pos").and_then(Value::as_i64).unwrap_or(0);
                let epoch = row.get("epoch").and_then(Value::as_str).map(str::to_string);
                if let Some(name) = row.get("feed").and_then(Value::as_str) {
                    let feed = self.feed(name, epoch, None);
                    feed.lock().unwrap().append(
                        &row.get("body").cloned().unwrap_or(Value::Null),
                        Some(&notes),
                    );
                } else if let Some(name) = row.get("trim").and_then(Value::as_str) {
                    if let Some(feed) = self.feeds.lock().unwrap().get(name) {
                        feed.lock().unwrap().trim(pos);
                    }
                } else if let Some(name) = row.get("renew").and_then(Value::as_str) {
                    if let Some(feed) = self.feeds.lock().unwrap().get(name) {
                        feed.lock().unwrap().epoch = epoch.unwrap_or_default();
                    }
                } else if let Some(from) = row.get("from").and_then(Value::as_str) {
                    let mark = notes.get("b").and_then(Value::as_str).unwrap_or("").to_string();
                    self.take(from, epoch.as_deref(), pos, &mark);
                    open.insert(
                        format!("{from}/{mark}/{pos}"),
                        (from.to_string(), pos, row.get("body").cloned().unwrap_or(Value::Null), notes),
                    );
                } else if let Some(act) = row.get("act").and_then(Value::as_str) {
                    let mark = notes.get("b").and_then(Value::as_str).unwrap_or("");
                    open.remove(&format!("{act}/{mark}/{pos}"));
                }
            }
        }
        for (_, (from, pos, body, notes)) in open {
            self.act(&from, pos, &body, &notes);
        }
    }

    /// Sends `body` to `to` (the `to/<id>` feed).
    pub fn send(&self, to: &str, body: &Value) -> i64 {
        self.append(&format!("to/{to}"), body, None)
    }

    /// Reads what `from` has for this node; survives either side restarting.
    pub fn listen(&self, from: &str) -> Arc<FeedSubscription> {
        let from = from.to_string();
        let start = self
            .taken
            .lock()
            .unwrap()
            .get(&from)
            .map(|(position, _)| position.clone())
            .unwrap_or(FeedPosition::new(None, 0, None));
        let node = self.clone_arc();
        let from_id = from.clone();
        let on_entries: Arc<dyn Fn(Vec<Value>, FeedChange) + Send + Sync> =
            Arc::new(move |entries, change| {
                for entry in &entries {
                    let Some(notes) = entry.as_array().and_then(|a| a.get(2)).and_then(|v| v.as_object()) else {
                        continue;
                    };
                    let Some(mark) = notes.get("b").and_then(Value::as_str) else {
                        continue;
                    };
                    let Some(pos) = entry.as_array().and_then(|a| a.first()).and_then(Value::as_i64) else {
                        continue;
                    };
                    let already = node
                        .taken
                        .lock()
                        .unwrap()
                        .get(&from_id)
                        .and_then(|(_, runs)| runs.get(mark))
                        .copied()
                        .unwrap_or(0);
                    if pos <= already {
                        continue; // told again after a fresh start
                    }
                    node.take(&from_id, Some(&change.epoch), pos, mark);
                    node.record(&json!({
                        "from": from_id,
                        "epoch": change.epoch,
                        "pos": pos,
                        "body": entry.as_array().and_then(|a| a.get(1)).cloned().unwrap_or(Value::Null),
                        "notes": Value::Object(notes.clone()),
                    }));
                    node.act(&from_id, pos, entry.as_array().and_then(|a| a.get(1)).unwrap_or(&Value::Null), notes);
                }
            });
        self.subscribe(&format!("{from}/to/{}", self.id), start, on_entries, None)
    }

    fn take(&self, from: &str, epoch: Option<&str>, pos: i64, mark: &str) {
        let mut taken = self.taken.lock().unwrap();
        let runs = taken
            .get(from)
            .map(|(_, runs)| runs.clone())
            .unwrap_or_default();
        let mut runs = runs;
        runs.insert(mark.to_string(), pos);
        taken.insert(
            from.to_string(),
            (
                FeedPosition::new(epoch.map(str::to_string), pos, Some(mark.to_string())),
                runs,
            ),
        );
    }

    /// Whatever a message makes this node write is stored together with
    /// "acted on".
    fn act(&self, from: &str, pos: i64, body: &Value, notes: &Map<String, Value>) {
        let this = self.clone_arc();
        let from = from.to_string();
        let body = body.clone();
        let notes = notes.clone();
        self.at_once(move || {
            let effect = this.on_message.as_ref().and_then(|f| f(&from, &body));
            this.record(&json!({
                "act": from,
                "pos": pos,
                "notes": Value::Object(notes),
                "effect": effect,
            }));
        });
    }

    fn introduce(&self, min_seq: i64) {
        let seq = std::cmp::max(
            self.now_ms(),
            (self.cards.lock().unwrap().get(&self.id).map(|c| c.seq).unwrap_or(0) + 1)
                .max(min_seq + 1),
        );
        let link_keys: Vec<String> = self.links.lock().unwrap().keys().cloned().collect();
        self.learn(&self.id.clone(), seq, link_keys, self.boot.clone(), None);
    }

    fn learn(&self, about: &str, seq: i64, its_links: Vec<String>, boot: String, from: Option<&Arc<HiveLink>>) {
        if self.retired.load(Ordering::SeqCst) {
            return;
        }
        let current = self.cards.lock().unwrap().get(about).map(|c| c.seq).unwrap_or(-1);
        if about == self.id && from.is_some() && boot != self.boot && seq >= current {
            // An earlier life still going round is answered once (including a
            // same-ms seq collision). One that answers back is alive: two
            // nodes with one name would write the same feeds, so this one stops.
            if self.rival.lock().unwrap().as_deref() == Some(boot.as_str()) {
                return self.retire();
            }
            *self.rival.lock().unwrap() = Some(boot.clone());
            return self.introduce(seq);
        }
        if seq <= current || (about == self.id && from.is_some()) {
            return;
        }
        {
            let mut cards = self.cards.lock().unwrap();
            cards.insert(
                about.to_string(),
                NodeCard {
                    seq,
                    links: its_links.clone(),
                    boot: boot.clone(),
                },
            );
        }
        // Cards older than the forget window are dropped (checked outside
        // the lock: `reaches` takes the link/card locks itself).
        let snapshot: Vec<(String, NodeCard)> = self
            .cards
            .lock()
            .unwrap()
            .iter()
            .map(|(id, card)| (id.clone(), card.clone()))
            .collect();
        for (id, card) in snapshot {
            if !self.reaches(&id) && self.elapsed_ms() > FORGET_MS && card.seq < seq - FORGET_MS {
                self.cards.lock().unwrap().remove(&id);
            }
        }
        let links_snapshot: Vec<Arc<HiveLink>> =
            self.links.lock().unwrap().values().cloned().collect();
        for link in links_snapshot {
            if from.map(|f| !Arc::ptr_eq(&link, f)).unwrap_or(true) {
                link.post(vec![
                    Value::String("node".into()),
                    Value::String(about.into()),
                    Value::Number(seq.into()),
                    Value::Array(its_links.iter().map(|s| Value::String(s.clone())).collect()),
                    Value::String(boot.clone()),
                ]);
            }
        }
        self.reroute();
        if let Some(on_nodes) = &self.on_nodes {
            on_nodes(&self.cards.lock().unwrap().clone());
        }
    }

    fn retire(&self) {
        if self.retired.swap(true, Ordering::SeqCst) {
            return;
        }
        let links: Vec<_> = self.links.lock().unwrap().values().cloned().collect();
        for link in links {
            link.down();
        }
        if let Some(on_rival) = &self.on_rival {
            on_rival();
        }
    }

    /// The directly linked neighbour on the route to `owner`, or `None` when
    /// `owner` is this node or cannot be reached.
    fn next(&self, owner: &str) -> Option<Arc<HiveLink>> {
        if let Some(direct) = self.links.lock().unwrap().get(owner) {
            return Some(direct.clone());
        }
        let mut seen: HashSet<String> = HashSet::from([owner.to_string()]);
        let mut ring = vec![owner.to_string()];
        while !ring.is_empty() {
            let mut outer = Vec::new();
            for at in ring {
                let Some(card) = self.cards.lock().unwrap().get(&at).cloned() else {
                    continue;
                };
                for peer in card.links {
                    if seen.contains(&peer) {
                        continue;
                    }
                    let peer_links = self.cards.lock().unwrap().get(&peer).map(|c| c.links.clone());
                    if !matches!(peer_links, Some(links) if links.contains(&at)) {
                        continue;
                    }
                    if peer == self.id {
                        return self.links.lock().unwrap().get(&at).cloned();
                    }
                    seen.insert(peer.clone());
                    outer.push(peer);
                }
            }
            ring = outer;
        }
        None
    }

    pub fn reaches(&self, other: &str) -> bool {
        other == self.id || self.next(other).is_some()
    }

    /// The directly linked neighbour on the route to `other`, or `None` when
    /// `other` is this node or cannot be reached.
    pub fn next_hop(&self, other: &str) -> Option<String> {
        if other == self.id {
            return None;
        }
        self.next(other).map(|link| link.peer.clone())
    }

    fn reroute(&self) {
        let subscriptions: Vec<_> = self.subscription_ids.lock().unwrap().values().cloned().collect();
        for sub in subscriptions {
            let next = self.next(&split_feed(&sub.feed).0);
            if next.as_ref().zip(sub.state.lock().unwrap().link.as_ref()).is_some_and(|(a, b)| Arc::ptr_eq(a, b)) {
                continue;
            }
            self.leave(&sub);
            if let Some(next) = next {
                self.open(&sub, &next);
            }
        }
    }

    /// Follows `feed` (`node/name`) over whatever route there is.
    pub fn subscribe(
        &self,
        feed: &str,
        from: FeedPosition,
        on_entries: Arc<dyn Fn(Vec<Value>, FeedChange) + Send + Sync>,
        on_gone: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Arc<FeedSubscription> {
        let sub = Arc::new(FeedSubscription {
            node: self.clone_arc(),
            feed: feed.to_string(),
            on_entries,
            on_gone,
            relay: false,
            state: Mutex::new(SubscriptionState {
                epoch: from.epoch.clone(),
                after: from.after,
                mark: from.mark.clone(),
                done: from.done,
                link: None,
                ch: 0,
            }),
        });
        self.subscription_ids
            .lock()
            .unwrap()
            .insert(Arc::as_ptr(&sub) as usize, sub.clone());
        if let Some(next) = self.next(&split_feed(feed).0) {
            self.open(&sub, &next);
        }
        sub
    }

    fn open(&self, sub: &Arc<FeedSubscription>, link: &Arc<HiveLink>) {
        let ch = link.last_ch.fetch_add(1, Ordering::SeqCst) + 1;
        {
            let mut state = sub.state.lock().unwrap();
            state.link = Some(link.clone());
            state.ch = ch;
        }
        link.reading.lock().unwrap().insert(ch, sub.clone());
        link.post(vec![
            Value::String("open".into()),
            Value::Number(ch.into()),
            Value::String(sub.feed.clone()),
            Value::Object(sub.position().to_json()),
        ]);
    }

    fn leave(&self, sub: &Arc<FeedSubscription>) {
        let (link, ch) = {
            let mut state = sub.state.lock().unwrap();
            let Some(link) = state.link.take() else {
                return;
            };
            (link, state.ch)
        };
        link.reading.lock().unwrap().remove(&ch);
        link.post(vec![
            Value::String("close".into()),
            Value::Number(ch.into()),
        ]);
    }

    /// `write` sends a frame to the neighbour `peer`.
    pub fn link(
        &self,
        peer: &str,
        write: Arc<dyn Fn(Vec<Value>) + Send + Sync>,
    ) -> Arc<HiveLink> {
        let old = self.links.lock().unwrap().get(peer).cloned();
        if let Some(old) = old {
            old.down();
        }
        let link = Arc::new(HiveLink {
            node: self.clone_arc(),
            peer: peer.to_string(),
            write,
            up: AtomicBool::new(!self.retired.load(Ordering::SeqCst)),
            last_ch: std::sync::atomic::AtomicI64::new(0),
            turns: std::sync::atomic::AtomicI64::new(0),
            flight: std::sync::atomic::AtomicI64::new(0),
            pumping: AtomicBool::new(false),
            budget: std::sync::atomic::AtomicU64::new((CHUNK as f64).to_bits()),
            quickest: std::sync::atomic::AtomicU64::new(f64::INFINITY.to_bits()),
            reading: Mutex::new(HashMap::new()),
            serving: Mutex::new(HashMap::new()),
        });
        if self.retired.load(Ordering::SeqCst) {
            return link;
        }
        self.links.lock().unwrap().insert(peer.to_string(), link.clone());
        let cards_snapshot: Vec<(String, NodeCard)> = self
            .cards
            .lock()
            .unwrap()
            .iter()
            .map(|(about, card)| (about.clone(), card.clone()))
            .collect();
        for (about, card) in cards_snapshot {
            if about != self.id {
                link.post(vec![
                    Value::String("node".into()),
                    Value::String(about.clone()),
                    Value::Number(card.seq.into()),
                    Value::Array(card.links.iter().map(|s| Value::String(s.clone())).collect()),
                    Value::String(card.boot.clone()),
                ]);
            }
        }
        self.introduce(0);
        link
    }

    fn remove_link(&self, peer: &str, link: &HiveLink) {
        let mut links = self.links.lock().unwrap();
        if links.get(peer).map(|l| std::ptr::eq(&**l, link)).unwrap_or(false) {
            links.remove(peer);
        }
    }

    fn receive(&self, link: &Arc<HiveLink>, frame: &[Value]) {
        match frame.first().and_then(Value::as_str) {
            Some("node") if frame.len() >= 5 => {
                let about = frame[1].as_str().unwrap_or("");
                let seq = frame[2].as_i64().unwrap_or(0);
                let its_links: Vec<String> = frame[3]
                    .as_array()
                    .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
                    .unwrap_or_default();
                let boot = frame[4].as_str().unwrap_or("");
                self.learn(about, seq, its_links, boot.to_string(), Some(&link));
            }
            Some("open") if frame.len() >= 4 => {
                let ch = frame[1].as_i64().unwrap_or(0);
                let feed = frame[2].as_str().unwrap_or("");
                let position = FeedPosition::from_json(frame.get(3));
                self.serve(link, ch, feed, position);
            }
            Some("data") if frame.len() >= 3 => {
                let ch = frame[1].as_i64().unwrap_or(0);
                let incoming = frame.get(2).and_then(|v| v.as_array());
                let first = frame.get(3).and_then(|v| v.as_object()).cloned().unwrap_or_default();
                self.take_data(link, ch, incoming, first);
            }
            Some("ack") if frame.len() >= 4 => {
                let ch = frame[1].as_i64().unwrap_or(0);
                let epoch = frame[2].as_str().map(str::to_string);
                let done = frame[3].as_i64().unwrap_or(0);
                let Some(reader) = link.serving.lock().unwrap().get(&ch).cloned() else {
                    return;
                };
                {
                    let mut guard = reader.lock().unwrap();
                    if guard.over || epoch.as_deref() != guard.epoch.as_deref() {
                        return;
                    }
                    let mut landed: Vec<(i64, usize, i64)> = Vec::new();
                    while !guard.inflight.is_empty() && guard.inflight.first().unwrap().0 <= done {
                        landed.push(guard.inflight.remove(0));
                    }
                    drop(guard);
                    for (pos, bytes, sent) in landed {
                        self.landed(link, &reader, pos, bytes, sent);
                    }
                }
                self.pump(link);
            }
            Some("close") if frame.len() >= 2 => {
                let ch = frame[1].as_i64().unwrap_or(0);
                if let Some(reader) = link.serving.lock().unwrap().remove(&ch) {
                    self.stop_serving(&reader);
                    self.pump(link);
                }
            }
            _ => {}
        }
    }

    fn landed(&self, link: &Arc<HiveLink>, reader: &Arc<Mutex<Reader>>, _pos: i64, bytes: usize, sent: i64) {
        let mut reader = reader.lock().unwrap();
        reader.flight -= bytes as i64;
        if reader.rank == 0 {
            return;
        }
        let budget = f64::from_bits(link.budget.load(Ordering::SeqCst));
        let full = link.flight.load(Ordering::SeqCst) > (budget / 2.0) as i64;
        let took = self.elapsed_ms() - sent;
        link.flight.fetch_sub(bytes as i64, Ordering::SeqCst);
        let quickest = f64::from_bits(link.quickest.load(Ordering::SeqCst));
        if (took as f64) < quickest {
            link.quickest.store((took as f64).to_bits(), Ordering::SeqCst);
        }
        if (took as f64) > quickest + DELAY_MS as f64 {
            link.budget.store(((budget * 0.8).max(LEAST as f64)).to_bits(), Ordering::SeqCst);
        } else if full {
            link.budget.store(((budget + bytes as f64).min(MOST as f64)).to_bits(), Ordering::SeqCst);
        }
    }

    fn take_data(
        &self,
        link: &Arc<HiveLink>,
        ch: i64,
        incoming: Option<&Vec<Value>>,
        first: Map<String, Value>,
    ) {
        let Some(sub) = link.reading.lock().unwrap().get(&ch).cloned() else {
            return;
        };
        if incoming.is_none() {
            link.reading.lock().unwrap().remove(&ch);
            self.subscription_ids.lock().unwrap().remove(&(Arc::as_ptr(&sub) as usize));
            sub.state.lock().unwrap().link = None;
            if let Some(on_gone) = &sub.on_gone {
                on_gone();
            }
            return;
        }
        let incoming = incoming.unwrap();
        let epoch = first.get("epoch").and_then(Value::as_str).map(str::to_string);
        let floor = first.get("floor").and_then(Value::as_i64);
        let reset = epoch.is_some();
        if let Some(epoch) = epoch {
            let mut state = sub.state.lock().unwrap();
            state.epoch = Some(epoch);
            state.after = floor.unwrap_or(0);
            state.mark = None;
            state.done = 0;
        }
        let after = {
            let mut state = sub.state.lock().unwrap();
            if let Some(last) = incoming.last() {
                if let Some(pos) = feed_entry_pos(last) {
                    state.after = pos;
                }
                state.mark = feed_entry_notes(last)
                    .and_then(|n| n.get("b"))
                    .and_then(Value::as_str)
                    .map(str::to_string);
            }
            state.after
        };
        let change = FeedChange {
            reset,
            epoch: sub.state.lock().unwrap().epoch.clone().unwrap_or_default(),
            floor,
            head: first.get("head").and_then(Value::as_i64),
        };
        (sub.on_entries)(incoming.clone(), change);
        if !incoming.is_empty() && !sub.relay {
            self.done_with(&sub, after);
        }
    }

    fn done_with(&self, sub: &Arc<FeedSubscription>, pos: i64) {
        let (link, ch, epoch) = {
            let mut state = sub.state.lock().unwrap();
            if pos <= state.done {
                return;
            }
            state.done = pos;
            (state.link.clone(), state.ch, state.epoch.clone())
        };
        if let Some(link) = link {
            link.post(vec![
                Value::String("ack".into()),
                Value::Number(ch.into()),
                Value::String(epoch.unwrap_or_default()),
                Value::Number(pos.into()),
            ]);
        }
    }

    fn is_mailbox(name: &str) -> bool {
        name.starts_with("to/") && !name.contains("/body/")
    }

    fn serve(&self, link: &Arc<HiveLink>, ch: i64, name: &str, from: FeedPosition) {
        let (owner, own) = split_feed(name);
        let mine = owner == self.id;
        let addressed = Self::is_mailbox(own);
        if !(self.may)(&link.peer, name) || (mine && !addressed && !self.feeds.lock().unwrap().contains_key(own)) {
            link.post(vec![
                Value::String("data".into()),
                Value::Number(ch.into()),
                Value::Null,
            ]);
            return;
        }
        let copy = if mine {
            None
        } else {
            Some(self.copy(name, &from))
        };
        let feed = copy
            .as_ref()
            .map(|c| c.lock().unwrap().feed.clone())
            .unwrap_or_else(|| self.feed(own, None, None));
        let agrees = feed.lock().unwrap().agrees(
            from.epoch.as_deref(),
            from.after,
            from.mark.as_deref(),
        );
        if mine && !agrees && from.epoch.as_deref() == Some(feed.lock().unwrap().epoch.as_str()) {
            // This node's disk went back in time.
            feed.lock().unwrap().epoch = new_hive_id();
            self.record(&json!({"renew": own, "epoch": feed.lock().unwrap().epoch}));
        }
        let rank = if addressed {
            0
        } else if own.starts_with("b/") {
            2
        } else {
            1
        };
        let reader = Arc::new(Mutex::new(Reader {
            link: link.clone(),
            ch,
            feed: feed.clone(),
            copy,
            epoch: from.epoch.clone(),
            pos: from.after,
            done: 0,
            first: true,
            over: !agrees,
            rank,
            inflight: Vec::new(),
            flight: 0,
            turn: 0,
        }));
        feed.lock().unwrap().readers.push(Arc::new(move || {
            // Wake the pump; the pump is driven by `pump` below.
        }));
        link.serving.lock().unwrap().insert(ch, reader);
        self.pump(link);
    }

    fn copy(&self, name: &str, from: &FeedPosition) -> Arc<Mutex<CopyState>> {
        if let Some(held) = self.copies.lock().unwrap().get(name).cloned() {
            let need = {
                let held = held.lock().unwrap();
                if held.feed.lock().unwrap().agrees(
                    from.epoch.as_deref(),
                    from.after,
                    from.mark.as_deref(),
                ) {
                    from.after
                } else {
                    0
                }
            };
            if need >= held.lock().unwrap().feed.lock().unwrap().floor {
                return held;
            }
            let link = held
                .lock()
                .unwrap()
                .sub
                .as_ref()
                .and_then(|s| s.state.lock().unwrap().link.clone());
            {
                let held_guard = held.lock().unwrap();
                let mut feed = held_guard.feed.lock().unwrap();
                let epoch = feed.epoch.clone();
                feed.restart(&epoch, need);
                feed.floor_mark = if need > 0 {
                    from.mark.clone()
                } else {
                    None
                };
            }
            if let Some(sub) = held.lock().unwrap().sub.clone() {
                self.leave(&sub);
                {
                    let mut state = sub.state.lock().unwrap();
                    state.after = need;
                    state.mark = held.lock().unwrap().feed.lock().unwrap().floor_mark.clone();
                    state.done = if sub.relay {
                        state.done.min(need.min(from.done))
                    } else {
                        need
                    };
                }
                if let Some(link) = link {
                    self.open(&sub, &link);
                }
            }
            return held;
        }
        let feed = Arc::new(Mutex::new(Feed::new(from.epoch.clone(), None)));
        {
            let mut feed = feed.lock().unwrap();
            feed.restart(from.epoch.as_deref().unwrap_or(""), from.after);
            feed.floor_mark = from.mark.clone();
        }
        let copy_arc = Arc::new(Mutex::new(CopyState {
            name: name.to_string(),
            feed: feed.clone(),
            readers: Vec::new(),
            sub: None,
            head: None,
        }));
        self.copies.lock().unwrap().insert(name.to_string(), copy_arc.clone());
        let copy_for_entries = copy_arc.clone();
        let on_entries: Arc<dyn Fn(Vec<Value>, FeedChange) + Send + Sync> =
            Arc::new(move |entries, change| {
                let copy_arc = &copy_for_entries;
                let mut copy = copy_arc.lock().unwrap();
                copy.head = change.head.or(copy.head);
                if change.reset {
                    copy.feed.lock().unwrap().restart(&change.epoch, change.floor.unwrap_or(0));
                    for reader in copy.readers.clone() {
                        let mut reader = reader.lock().unwrap();
                        reader.done = 0;
                        reader.over = true;
                    }
                }
                copy.feed.lock().unwrap().accept(&entries);
            });
        let sub = self.subscribe(name, from.clone(), on_entries, None);
        copy_arc.lock().unwrap().sub = Some(sub);
        copy_arc
    }

    fn stop_serving(&self, reader: &Arc<Mutex<Reader>>) {
        let (feed, rank, flight, link, copy) = {
            let mut reader = reader.lock().unwrap();
            (reader.feed.clone(), reader.rank, reader.flight, reader.link.clone(), reader.copy.clone())
        };
        feed.lock().unwrap().readers.clear();
        if rank != 0 && flight > 0 {
            link.flight.fetch_sub(flight, Ordering::SeqCst);
            if link.up.load(Ordering::SeqCst) {
                self.pump(&link);
            }
        }
        let Some(copy) = copy else {
            return;
        };
        let mut copy = copy.lock().unwrap();
        copy.readers.retain(|r| !Arc::ptr_eq(r, reader));
        if !copy.readers.is_empty() {
            return;
        }
        if let Some(sub) = copy.sub.clone() {
            sub.close();
        }
        self.copies.lock().unwrap().remove(&copy.name);
    }

    fn pump(&self, link: &Arc<HiveLink>) {
        if link.pumping.swap(true, Ordering::SeqCst) {
            return;
        }
        let this = self.clone_arc();
        let link = link.clone();
        tokio::spawn(async move {
            link.pumping.store(false, Ordering::SeqCst);
            for rank in 0..3 {
                loop {
                    let mut waiting: Vec<Arc<Mutex<Reader>>> = link
                        .serving
                        .lock()
                        .unwrap()
                        .values()
                        .filter(|r| r.lock().unwrap().rank == rank)
                        .cloned()
                        .collect();
                    waiting.sort_by(|a, b| {
                        let (a, b) = (a.lock().unwrap(), b.lock().unwrap());
                        a.turn.cmp(&b.turn).then(a.ch.cmp(&b.ch))
                    });
                    let mut more = false;
                    for reader in waiting {
                        if this.step(&link, &reader) {
                            more = true;
                            reader.lock().unwrap().turn =
                                link.turns.fetch_add(1, Ordering::SeqCst) + 1;
                        }
                    }
                    if !more {
                        break;
                    }
                }
            }
        });
    }

    fn step(&self, link: &Arc<HiveLink>, reader: &Arc<Mutex<Reader>>) -> bool {
        let mut reader = reader.lock().unwrap();
        if !link.up.load(Ordering::SeqCst) {
            return false;
        }
        let feed = reader.feed.clone();
        let over = reader.over || reader.epoch.as_deref() != Some(feed.lock().unwrap().epoch.as_str())
            || reader.pos < feed.lock().unwrap().floor;
        if !over && !reader.first && reader.pos >= feed.lock().unwrap().head {
            return false;
        }
        if over {
            if reader.rank != 0 {
                link.flight.fetch_sub(reader.flight, Ordering::SeqCst);
            }
            reader.epoch = Some(feed.lock().unwrap().epoch.clone());
            reader.pos = feed.lock().unwrap().floor;
            reader.done = feed.lock().unwrap().floor;
            reader.over = false;
            reader.flight = 0;
            reader.inflight.clear();
        }
        let room = if reader.rank == 0 {
            MESSAGES - reader.flight
        } else {
            f64::from_bits(link.budget.load(Ordering::SeqCst)) as i64 - link.flight.load(Ordering::SeqCst)
        };
        let entries = if room > 0 {
            feed.lock().unwrap().after(reader.pos, Some(CHUNK.min(room.max(0) as usize)))
        } else {
            Vec::new()
        };
        if !entries.is_empty() {
            let bytes: usize = entries.iter().map(feed_entry_size).sum();
            let pos = feed_entry_pos(entries.last().unwrap()).unwrap_or(reader.pos);
            reader.pos = pos;
            reader.flight += bytes as i64;
            reader.inflight.push((pos, bytes, self.elapsed_ms()));
            if reader.rank != 0 {
                link.flight.fetch_add(bytes as i64, Ordering::SeqCst);
            }
        } else if !over && !reader.first {
            if room > 0 {
                reader.pos = feed.lock().unwrap().head;
            }
            return false;
        }
        let first = reader.first;
        let ch = reader.ch;
        reader.first = false;
        let mut frame = vec![
            Value::String("data".into()),
            Value::Number(ch.into()),
            Value::Array(entries.clone()),
        ];
        if over || first {
            let mut meta = Map::new();
            meta.insert(
                "head".into(),
                Value::Number(feed.lock().unwrap().head.into()),
            );
            if over {
                meta.insert(
                    "epoch".into(),
                    Value::String(feed.lock().unwrap().epoch.clone()),
                );
                meta.insert(
                    "floor".into(),
                    Value::Number(feed.lock().unwrap().floor.into()),
                );
            }
            frame.push(Value::Object(meta));
        }
        drop(reader);
        link.post(frame);
        true
    }

    fn clone_arc(&self) -> Arc<Self> {
        self.self_weak
            .get()
            .and_then(std::sync::Weak::upgrade)
            .expect("HiveNode used after Arc drop")
    }
}
