//! A feed: one writer, append-only, readable from any position. The Host's
//! copy of this file is `lib/hive/feed.js`; the two are held together by
//! `test/fixtures/hive_conformance.json`.
//!
//! An entry is `[pos, body, notes?]`. The notes are for the feed, not the
//! reader, and unknown ones travel on untouched: `k` names a key and `x: k`
//! supersedes every earlier entry with that key, so a feed keeps only what
//! still matters (stream deltas share a key their final message clears).
//! Reading "after p" from a compacted feed always leads to the current state.
//!
//! A feed that is kept on disk also marks each entry with the run of the
//! program that wrote it (`b`). A disk can go back in time, and then the same
//! position is written twice; but one run never writes a position twice, so
//! position and mark together say whether two copies agree up to there.
//!
//! Ported from `packages/dsh_client`'s `hive/feed.dart`.

use serde_json::Value;
use base64::Engine as _;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// `base64url(6 random bytes)` node/feed identifier.
pub fn new_hive_id() -> String {
    let mut bytes = [0u8; 6];
    rand_fill(&mut bytes);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn rand_fill(bytes: &mut [u8]) {
    let mut state = COUNTER.fetch_add(1, Ordering::Relaxed)
        ^ (std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos() as u64)
            .unwrap_or(0));
    for byte in bytes.iter_mut() {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        *byte = (state & 0xff) as u8;
    }
}

pub fn feed_entry_size(entry: &Value) -> usize {
    serde_json::to_string(entry).map(|s| s.len()).unwrap_or(0)
}

#[derive(Clone)]
pub struct Feed {
    pub epoch: String,
    pub max_entries: Option<usize>,
    pub head: i64,
    pub floor: i64,
    pub floor_mark: Option<String>,
    /// Position to entry, in order.
    pub entries: BTreeMap<i64, Value>,
    keys: std::collections::HashMap<String, Vec<i64>>,
    pub readers: Vec<Arc<dyn Fn() + Send + Sync>>,
    pub on_left: Option<Arc<dyn Fn() + Send + Sync>>,
}

use std::sync::Arc;

impl Feed {
    pub fn new(epoch: Option<String>, max_entries: Option<usize>) -> Self {
        Feed {
            epoch: epoch.unwrap_or_else(new_hive_id),
            max_entries,
            head: 0,
            floor: 0,
            floor_mark: None,
            entries: BTreeMap::new(),
            keys: std::collections::HashMap::new(),
            readers: Vec::new(),
            on_left: None,
        }
    }

    pub fn append(&mut self, body: &Value, notes: Option<&serde_json::Map<String, Value>>) -> i64 {
        let mut entry = Vec::with_capacity(3);
        entry.push(Value::Number((self.head + 1).into()));
        entry.push(body.clone());
        if let Some(notes) = notes {
            entry.push(Value::Object(notes.clone()));
        }
        self.accept(std::slice::from_ref(&Value::Array(entry)));
        self.head
    }

    /// Entries from the writer, or from another copy of this feed.
    pub fn accept(&mut self, incoming: &[Value]) {
        for entry in incoming {
            let Some(array) = entry.as_array() else {
                continue;
            };
            let Some(pos) = array.first().and_then(Value::as_i64) else {
                continue;
            };
            if pos <= self.head {
                continue;
            }
            let notes = array.get(2).and_then(|v| v.as_object());
            let key = notes.and_then(|n| n.get("k")).and_then(Value::as_str);
            let clear = notes.and_then(|n| n.get("x")).and_then(Value::as_str);
            if let Some(clear) = clear {
                if let Some(positions) = self.keys.remove(clear) {
                    for p in positions {
                        self.entries.remove(&p);
                    }
                }
            }
            if let Some(key) = key {
                self.keys.entry(key.to_string()).or_default().push(pos);
            }
            self.entries.insert(pos, entry.clone());
            self.head = pos;
        }
        if let Some(max) = self.max_entries {
            while self.entries.len() > max {
                if let Some(first) = self.entries.keys().next().copied() {
                    self.trim(first);
                } else {
                    break;
                }
            }
        }
        let readers = self.readers.clone();
        for reader in readers {
            reader();
        }
    }

    /// Forgets everything up to `pos`: a reader older than this starts over.
    pub fn trim(&mut self, pos: i64) {
        self.floor_mark = self.mark_at(pos).or(self.floor_mark.clone());
        while let Some(first) = self.entries.keys().next().copied() {
            if first > pos {
                break;
            }
            self.entries.remove(&first);
        }
        self.floor = self.floor.max(pos);
    }

    /// The run that wrote what is at `pos`, or the last thing held before it.
    pub fn mark_at(&self, pos: i64) -> Option<String> {
        let mut p = pos.min(self.head);
        while p > self.floor {
            if let Some(entry) = self.entries.get(&p) {
                if let Some(mark) = entry
                    .as_array()
                    .and_then(|a| a.get(2))
                    .and_then(|v| v.as_object())
                    .and_then(|n| n.get("b"))
                    .and_then(Value::as_str)
                {
                    return Some(mark.to_string());
                }
            }
            p -= 1;
        }
        self.floor_mark.clone()
    }

    /// Whether a reader that got as far as `after` read this same feed, not
    /// one it has since diverged from.
    pub fn agrees(&self, epoch: Option<&str>, after: i64, mark: Option<&str>) -> bool {
        epoch == Some(self.epoch.as_str())
            && (after == 0 || mark.is_none() || (after <= self.head && self.mark_at(after).as_deref() == mark))
    }

    /// Holds nothing, as if about to be read for the first time.
    pub fn restart(&mut self, epoch: &str, floor: i64) {
        self.epoch = epoch.to_string();
        self.floor = floor;
        self.head = floor;
        self.floor_mark = None;
        self.entries.clear();
        self.keys.clear();
    }

    /// What is held after `pos`, up to about `max_bytes`.
    pub fn after(&self, pos: i64, max_bytes: Option<usize>) -> Vec<Value> {
        let mut out = Vec::new();
        let mut bytes = 0usize;
        let mut add = |entry: &Value, bytes: &mut usize, out: &mut Vec<Value>| -> bool {
            out.push(entry.clone());
            *bytes += feed_entry_size(entry);
            max_bytes.is_none_or(|max| *bytes < max)
        };
        if self.head - pos < self.entries.len() as i64 {
            let mut p = pos + 1;
            while p <= self.head {
                if let Some(entry) = self.entries.get(&p) {
                    if !add(entry, &mut bytes, &mut out) {
                        break;
                    }
                }
                p += 1;
            }
        } else {
            for entry in self.entries.values() {
                let entry_pos = entry.as_array().and_then(|a| a.first()).and_then(Value::as_i64).unwrap_or(0);
                if entry_pos > pos && !add(entry, &mut bytes, &mut out) {
                    break;
                }
            }
        }
        out
    }
}

pub fn feed_entry_pos(entry: &Value) -> Option<i64> {
    entry.as_array().and_then(|a| a.first()).and_then(Value::as_i64)
}

pub fn feed_entry_body(entry: &Value) -> Option<&Value> {
    entry.as_array().and_then(|a| a.get(1))
}

pub fn feed_entry_notes(entry: &Value) -> Option<&serde_json::Map<String, Value>> {
    entry.as_array().and_then(|a| a.get(2)).and_then(|v| v.as_object())
}
