//! The companion's vitals, confirmed memories and migration snapshots over
//! the `/dsh-go/v1/companion` HTTP bridge. Ported from
//! `packages/dsh_client`'s `companion_api.dart` (HTTP-only: the local engine
//! or an SSH tunnel; the remote tunnel cannot reach it).
//!
//! Migration snapshots are validated strictly: a malformed row is a
//! protocol error, not a silently dropped entry.

use crate::DshClient;
use dsh_core::error::{DshError, DshResult, RemoteError};
use dsh_core::json::{as_int, as_list_or_empty, as_string, as_string_list, try_decode_json};
use serde_json::{json, Map, Value};
use std::time::Duration;

pub const DSH_GO_COMPANION_PATH: &str = "/dsh-go/v1/companion";

const MAX_SAFE_INTEGER: i64 = 9007199254740991;

#[derive(Debug, Clone, PartialEq)]
pub struct CompanionVitals {
    /// 0–1: how pleased she is right now (rule variable, not a measurement).
    pub valence: f64,
    /// 0–1: how lively.
    pub energy: f64,
    /// 0–1: how well she knows the person; never decays with absence.
    pub closeness: f64,
    /// `idle` / `snack` / `play` / `rest`; unknown names read as idle.
    pub activity: String,
    pub activity_until_ms: Option<i64>,
    pub last_visit_at_ms: Option<i64>,
    pub last_interaction_at_ms: Option<i64>,
    pub thought: Option<String>,
}

impl CompanionVitals {
    pub fn from_json(json: Option<&Value>) -> Self {
        let map = json.and_then(|v| v.as_object());
        let unit = |key: &str, fallback: f64| -> f64 {
            map.and_then(|m| m.get(key))
                .and_then(|v| v.as_f64())
                .unwrap_or(fallback)
                .clamp(0.0, 1.0)
        };
        CompanionVitals {
            valence: unit("valence", 0.25),
            energy: unit("energy", 0.75),
            closeness: unit("closeness", 0.0),
            activity: as_string(map.and_then(|m| m.get("activity"))).unwrap_or("idle").to_string(),
            activity_until_ms: map.and_then(|m| as_int(m.get("activityUntil"))),
            last_visit_at_ms: map.and_then(|m| as_int(m.get("lastVisitAt"))),
            last_interaction_at_ms: map.and_then(|m| as_int(m.get("lastInteractionAt"))),
            thought: as_string(map.and_then(|m| m.get("thought"))).map(str::to_string),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct CompanionSnapshot {
    pub store_id: String,
    pub revision: i64,
    pub memory_revision: i64,
    pub vitals: CompanionVitals,
    /// The Host's clock when it projected `vitals`.
    pub as_of_ms: Option<i64>,
    /// The Host keeps confirmed memories.
    pub memories: bool,
    /// The Host puts them in front of her by itself (not yet: false).
    pub automatic_recall: bool,
}

impl CompanionSnapshot {
    pub fn from_json(json: Option<&Value>) -> Option<Self> {
        let map = json.and_then(|v| v.as_object())?;
        let store_id = as_string(map.get("storeId"))?;
        let revision = as_int(map.get("revision"))?;
        let capabilities = map
            .get("capabilities")
            .and_then(|v| v.as_object())
            .cloned()
            .unwrap_or_default();
        Some(CompanionSnapshot {
            store_id: store_id.to_string(),
            revision,
            memory_revision: as_int(map.get("memoryRevision")).unwrap_or(0),
            vitals: CompanionVitals::from_json(map.get("state")),
            as_of_ms: as_int(map.get("asOf")),
            memories: capabilities.get("memories") == Some(&Value::Bool(true)),
            automatic_recall: capabilities.get("automaticRecall") == Some(&Value::Bool(true)),
        })
    }

    /// How long her current activity has left, on the Host's own clock
    /// (never the phone's: the two can disagree).
    pub fn activity_left_ms(&self) -> i64 {
        let (Some(until), Some(now)) = (self.vitals.activity_until_ms, self.as_of_ms) else {
            return 0;
        };
        if self.vitals.activity == "idle" {
            return 0;
        }
        (until - now).max(0)
    }
}

/// Provenance supplied by the confirming UI, not proof of user approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompanionMemorySource {
    pub kind: String,
    pub session_id: Option<String>,
    pub message_id: Option<String>,
}

impl CompanionMemorySource {
    pub fn from_json(json: Option<&Value>) -> Self {
        let map = json.and_then(|v| v.as_object());
        CompanionMemorySource {
            kind: as_string(map.and_then(|m| m.get("kind"))).unwrap_or("manual").to_string(),
            session_id: as_string(map.and_then(|m| m.get("sessionId"))).map(str::to_string),
            message_id: as_string(map.and_then(|m| m.get("messageId"))).map(str::to_string),
        }
    }

    pub fn to_json(&self) -> Map<String, Value> {
        let mut map = Map::new();
        map.insert("kind".into(), Value::String(self.kind.clone()));
        if let Some(session_id) = &self.session_id {
            map.insert("sessionId".into(), Value::String(session_id.clone()));
        }
        if let Some(message_id) = &self.message_id {
            map.insert("messageId".into(), Value::String(message_id.clone()));
        }
        map
    }
}

/// One thing she remembers, as the person confirmed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompanionMemory {
    pub id: String,
    pub text: String,
    /// `fact` / `preference` / `episode`.
    pub kind: String,
    pub keywords: Vec<String>,
    pub pinned: bool,
    pub source: CompanionMemorySource,
    pub expires_at_ms: Option<i64>,
    pub created_at_ms: Option<i64>,
    pub updated_at_ms: Option<i64>,
}

impl CompanionMemory {
    pub fn from_json(json: Option<&Value>) -> Option<Self> {
        let map = json.and_then(|v| v.as_object())?;
        let id = as_string(map.get("id"))?;
        let text = as_string(map.get("text"))?;
        Some(CompanionMemory {
            id: id.to_string(),
            text: text.to_string(),
            kind: as_string(map.get("kind")).unwrap_or("fact").to_string(),
            keywords: as_string_list(map.get("keywords")),
            pinned: map.get("pinned") == Some(&Value::Bool(true)),
            source: CompanionMemorySource::from_json(map.get("source")),
            expires_at_ms: as_int(map.get("expiresAt")),
            created_at_ms: as_int(map.get("createdAt")),
            updated_at_ms: as_int(map.get("updatedAt")),
        })
    }

    /// What a write sends: the server owns the timestamps.
    pub fn to_write(&self) -> Map<String, Value> {
        let mut map = Map::new();
        map.insert("id".into(), Value::String(self.id.clone()));
        map.insert("kind".into(), Value::String(self.kind.clone()));
        map.insert("text".into(), Value::String(self.text.clone()));
        map.insert(
            "keywords".into(),
            Value::Array(self.keywords.iter().map(|k| Value::String(k.clone())).collect()),
        );
        map.insert("pinned".into(), Value::Bool(self.pinned));
        map.insert("source".into(), Value::Object(self.source.to_json()));
        map.insert(
            "expiresAt".into(),
            self.expires_at_ms.map_or(Value::Null, |ms| Value::Number(ms.into())),
        );
        map
    }

    pub fn validate_write(&self) -> DshResult<()> {
        if !migration_memory(&Value::Object(self.to_write()), false) {
            return Err(DshError::Remote(RemoteError {
                code: "companion/invalid-request".into(),
                message: "Invalid companion memory".into(),
                details: json!({"status": 400}).as_object().unwrap().clone(),
            }));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompanionMemories {
    pub store_id: String,
    pub revision: i64,
    pub memory_revision: i64,
    pub memories: Vec<CompanionMemory>,
}

/// A migration snapshot: strictly validated, duplicate ids rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompanionMigrationSnapshot {
    pub store_id: String,
    pub revision: i64,
    pub memory_revision: i64,
    pub memories: Vec<CompanionMemory>,
}

impl CompanionMigrationSnapshot {
    pub fn from_json(json: Option<&Value>) -> DshResult<Self> {
        let Some(map) = json.and_then(|v| v.as_object()) else {
            return Err(DshError::Protocol("Invalid companion migration snapshot".into()));
        };
        let rows = map.get("memories").and_then(|v| v.as_array());
        let revision = as_int(map.get("revision"));
        let memory_revision = as_int(map.get("memoryRevision"));
        let valid = map.get("v").and_then(Value::as_i64) == Some(1)
            && migration_uuid(map.get("storeId"))
            && migration_integer(map.get("revision"))
            && migration_integer(map.get("memoryRevision"))
            && memory_revision.is_some_and(|m| revision.is_some_and(|r| m <= r))
            && rows.is_some_and(|r| r.len() <= 256 && r.iter().all(|row| migration_memory(row, true)));
        if !valid {
            return Err(DshError::Protocol("Invalid companion migration snapshot".into()));
        }
        let mut memories = Vec::new();
        for row in rows.unwrap() {
            let memory = CompanionMemory::from_json(Some(row)).ok_or_else(|| {
                DshError::Protocol("Invalid companion migration snapshot".into())
            })?;
            memories.push(memory);
        }
        let unique = memories
            .iter()
            .map(|m| m.id.to_lowercase())
            .collect::<std::collections::HashSet<_>>()
            .len()
            == memories.len();
        if !unique {
            return Err(DshError::Protocol("Duplicate companion migration memory".into()));
        }
        Ok(CompanionMigrationSnapshot {
            store_id: as_string(map.get("storeId")).unwrap().to_lowercase(),
            revision: revision.unwrap(),
            memory_revision: memory_revision.unwrap(),
            memories,
        })
    }

    /// Advance only from the acknowledgement for our own conditional
    /// deletion.
    pub fn after_deletion(&self, id: &str, value: Option<&Value>) -> DshResult<Self> {
        let Some(map) = value.and_then(|v| v.as_object()) else {
            return Err(DshError::Protocol("Unconfirmed companion migration deletion".into()));
        };
        let Some(deleted) = map.get("deleted").and_then(Value::as_bool) else {
            return Err(DshError::Protocol("Unconfirmed companion migration deletion".into()));
        };
        let store_ok = as_string(map.get("storeId"))
            .is_some_and(|s| s.to_lowercase() == self.store_id);
        let revision_ok = as_int(map.get("revision")) == Some(self.revision + deleted as i64);
        let memory_ok = as_int(map.get("memoryRevision"))
            == Some(self.memory_revision + deleted as i64);
        if map.get("v").and_then(Value::as_i64) != Some(1) || !store_ok || !revision_ok || !memory_ok {
            return Err(DshError::Protocol("Unconfirmed companion migration deletion".into()));
        }
        Ok(CompanionMigrationSnapshot {
            store_id: self.store_id.clone(),
            revision: self.revision + deleted as i64,
            memory_revision: self.memory_revision + deleted as i64,
            memories: self
                .memories
                .iter()
                .filter(|m| m.id.to_lowercase() != id.to_lowercase())
                .cloned()
                .collect(),
        })
    }
}

/// The bridge's process identity and this session's setting revision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompanionPromptCapability {
    pub instance_id: String,
    pub session_id: String,
    pub profile_revision: i64,
    pub profile_accepted: Option<bool>,
    /// Older prompt-context hosts omit this field and use query sidecars.
    /// `automatic` means C902 is the sole memory provider for this target;
    /// it is not a claim that a recall binding is still ready.
    pub memory_mode: String,
    /// Host-owned memory generation, when advertised.
    pub memory_epoch: Option<i64>,
    /// The runtime can attach the phone's already selected block to this
    /// request without writing it into the Session or system projections.
    pub phone_memory: bool,
    /// v3 preserves the phone's selected layers and source labels, and
    /// supports deviceContext.
    pub phone_memory_version: i64,
    /// This bridge accepts a shared page in the matching request-only sidecar.
    pub selected_page: bool,
    /// This bridge takes the hive tools of the phone and what she heard of
    /// her rooms.
    pub hive: bool,
    /// This bridge also allows the extended hive admin tools (invite, kick,
    /// member_config, task, delete) over the session-tools channel.
    pub hive_admin: bool,
    /// Owner-only observations for marked ordinary chat calls.
    pub chat_usage: bool,
}

impl CompanionPromptCapability {
    pub fn from_json(value: Option<&Value>) -> Option<Self> {
        let map = value.and_then(|v| v.as_object())?;
        let instance = as_string(map.get("instanceId")).filter(|s| !s.is_empty())?;
        let session = as_string(map.get("sessionId")).filter(|s| !s.is_empty())?;
        let revision = as_int(map.get("profileRevision"))?;
        let memory_mode = if map.contains_key("memoryMode") {
            as_string(map.get("memoryMode"))?
        } else {
            "query"
        };
        let memory_epoch = as_int(map.get("memoryEpoch"));
        let phone_memory = map.get("phoneMemory") == Some(&Value::Bool(true));
        let phone_memory_version = map.get("phoneMemoryVersion").and_then(Value::as_i64);
        let valid = map.get("v").and_then(Value::as_i64) == Some(1)
            && map.get("supported") == Some(&Value::Bool(true))
            && (0..=MAX_SAFE_INTEGER).contains(&revision)
            && matches!(memory_mode, "query" | "automatic" | "phone")
            && (!map.contains_key("phoneMemory")
                || map.get("phoneMemory").is_some_and(Value::is_boolean))
            && (!map.contains_key("phoneMemoryVersion")
                || (phone_memory
                    && phone_memory_version.is_some_and(|v| v >= 2)))
            && (!map.contains_key("chatUsage") || map.get("chatUsage").is_some_and(Value::is_boolean))
            && (!map.contains_key("hiveAdmin") || map.get("hiveAdmin").is_some_and(Value::is_boolean))
            && (memory_mode != "phone" || phone_memory)
            && (!map.contains_key("memoryEpoch")
                || memory_epoch.is_some_and(|e| (0..=MAX_SAFE_INTEGER).contains(&e)))
            && (!map.contains_key("profileAccepted")
                || map.get("profileAccepted").is_some_and(Value::is_boolean));
        if !valid {
            return None;
        }
        Some(CompanionPromptCapability {
            instance_id: instance.to_string(),
            session_id: session.to_string(),
            profile_revision: revision,
            profile_accepted: map.get("profileAccepted").and_then(Value::as_bool),
            memory_mode: memory_mode.to_string(),
            memory_epoch,
            phone_memory,
            phone_memory_version: phone_memory_version.unwrap_or(if phone_memory { 2 } else { 0 }),
            selected_page: map.get("selectedPage") == Some(&Value::Bool(true)),
            hive: map.get("hive") == Some(&Value::Bool(true)),
            hive_admin: map.get("hiveAdmin") == Some(&Value::Bool(true)),
            chat_usage: map.get("chatUsage") == Some(&Value::Bool(true)),
        })
    }
}

fn migration_uuid(value: Option<&Value>) -> bool {
    let Some(text) = value.and_then(Value::as_str) else {
        return false;
    };
    let text = text.to_ascii_lowercase();
    let bytes = text.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    let hex = |b: u8| b.is_ascii_hexdigit();
    [8, 13, 18, 23].iter().all(|&i| bytes[i] == b'-')
        && bytes
            .iter()
            .enumerate()
            .all(|(i, &b)| [8, 13, 18, 23].contains(&i) || hex(b))
        && matches!(bytes[14], b'1'..=b'8')
        && matches!(bytes[19], b'8' | b'9' | b'a' | b'b')
}

fn migration_integer(value: Option<&Value>) -> bool {
    value
        .and_then(Value::as_i64)
        .is_some_and(|n| (0..=MAX_SAFE_INTEGER).contains(&n))
}

fn migration_time(value: Option<&Value>) -> bool {
    migration_integer(value)
        && value
            .and_then(Value::as_i64)
            .is_some_and(|n| n <= 8640000000000000)
}

fn migration_text(value: Option<&Value>, limit: usize, multiline: bool) -> bool {
    let Some(text) = value.and_then(Value::as_str) else {
        return false;
    };
    if text.chars().count() > limit {
        return false;
    }
    if text
        .chars()
        .all(|c| matches!(c, '\u{9}'..='\u{d}' | '\u{20}' | '\u{a0}' | '\u{1680}' | '\u{2000}'..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}' | '\u{feff}'))
    {
        return false;
    }
    let bad = if multiline {
        |c: char| matches!(c, '\u{0}'..='\u{8}' | '\u{b}' | '\u{c}' | '\u{e}'..='\u{1f}' | '\u{7f}')
    } else {
        |c: char| matches!(c, '\u{0}'..='\u{1f}' | '\u{7f}')
    };
    !text.chars().any(bad)
}

fn migration_memory(value: &Value, stored: bool) -> bool {
    let Some(map) = value.as_object() else {
        return false;
    };
    let mut keys: std::collections::HashSet<&str> = [
        "id", "kind", "text", "keywords", "pinned", "source", "expiresAt",
    ]
    .into_iter()
    .collect();
    if stored {
        keys.insert("createdAt");
        keys.insert("updatedAt");
    }
    if !map.keys().map(String::as_str).collect::<std::collections::HashSet<_>>().is_subset(&keys) {
        return false;
    }
    if !keys.iter().all(|k| map.contains_key(*k)) {
        return false;
    }
    if !migration_uuid(map.get("id")) {
        return false;
    }
    if !matches!(
        map.get("kind").and_then(Value::as_str),
        Some("fact" | "preference" | "episode")
    ) {
        return false;
    }
    if !migration_text(map.get("text"), 512, true) {
        return false;
    }
    if map.get("pinned").is_none_or(|v| !v.is_boolean()) {
        return false;
    }
    if !matches!(map.get("expiresAt"), Some(Value::Null) | None)
        && !migration_time(map.get("expiresAt"))
    {
        return false;
    }
    if stored {
        let created = as_int(map.get("createdAt"));
        let updated = as_int(map.get("updatedAt"));
        if !migration_time(map.get("createdAt"))
            || !migration_time(map.get("updatedAt"))
            || created.is_some_and(|c| updated.is_some_and(|u| c > u))
        {
            return false;
        }
    }
    let Some(keywords) = map.get("keywords").and_then(|v| v.as_array()) else {
        return false;
    };
    if keywords.len() > 8 || !keywords.iter().all(|k| migration_text(Some(k), 24, false)) {
        return false;
    }
    let Some(source) = map.get("source").and_then(|v| v.as_object()) else {
        return false;
    };
    if !matches!(
        source.get("kind").and_then(Value::as_str),
        Some("manual" | "user-confirmed")
    ) {
        return false;
    }
    if !source
        .keys()
        .all(|k| matches!(k.as_str(), "kind" | "sessionId" | "messageId"))
    {
        return false;
    }
    ["sessionId", "messageId"].iter().all(|key| {
        !source.contains_key(*key)
            || source
                .get(*key)
                .is_some_and(|v| v.as_str().is_some_and(|s| s.len() <= 128 && migration_text(Some(v), 128, false)))
    })
}

fn companion_http_error(path: &str, response: &dsh_core::connection::DshHttpResponse) -> DshError {
    let error = try_decode_json(&response.text())
        .and_then(|v| v.as_object().cloned())
        .and_then(|m| m.get("error").and_then(|v| v.as_object().cloned()));
    let code = error.as_ref().and_then(|e| as_string(e.get("code")));
    DshError::Remote(RemoteError {
        code: code.map(str::to_string).unwrap_or_else(|| format!("companion/http-{}", response.status_code)),
        message: error
            .as_ref()
            .and_then(|e| as_string(e.get("message")))
            .map(str::to_string)
            .unwrap_or_else(|| format!("{path}: HTTP {}", response.status_code)),
        details: json!({"route": path, "status": response.status_code})
            .as_object()
            .unwrap()
            .clone(),
    })
}

impl DshClient {
    fn bridge(&self) -> DshResult<&std::sync::Arc<dsh_core::connection::DshConnection>> {
        self.http_carrier()
            .map(|c| c.connection())
            .ok_or_else(|| DshError::Remote(RemoteError {
                code: "companion/unsupported".into(),
                message: "The companion bridge is HTTP only".into(),
                details: Default::default(),
            }))
    }

    pub async fn companion_snapshot(
        &self,
        timeout: Duration,
    ) -> DshResult<Option<CompanionSnapshot>> {
        let bridge = self.bridge()?;
        let path = format!("{DSH_GO_COMPANION_PATH}/snapshot");
        let response = bridge.get(&path, Some(timeout)).await?;
        if response.status_code != 200 {
            return Err(companion_http_error(&path, &response));
        }
        Ok(CompanionSnapshot::from_json(try_decode_json(&response.text()).as_ref()))
    }

    pub async fn companion_event(
        &self,
        event: &str,
        timeout: Duration,
    ) -> DshResult<CompanionSnapshot> {
        let bridge = self.bridge()?;
        let path = format!("{DSH_GO_COMPANION_PATH}/event");
        let response = bridge
            .post_json(&path, &json!({"event": event}), Some(timeout))
            .await?;
        if response.status_code != 200 {
            return Err(companion_http_error(&path, &response));
        }
        CompanionSnapshot::from_json(try_decode_json(&response.text()).as_ref())
            .ok_or_else(|| DshError::Protocol(format!("{path}: not a companion snapshot")))
    }

    pub async fn companion_memories(&self, timeout: Duration) -> DshResult<CompanionMemories> {
        let bridge = self.bridge()?;
        let path = format!("{DSH_GO_COMPANION_PATH}/memories");
        let response = bridge.get(&path, Some(timeout)).await?;
        if response.status_code != 200 {
            return Err(companion_http_error(&path, &response));
        }
        let map = try_decode_json(&response.text()).and_then(|v| v.as_object().cloned());
        let (Some(store_id), Some(revision)) = (
            map.as_ref().and_then(|m| as_string(m.get("storeId"))),
            map.as_ref().and_then(|m| as_int(m.get("revision"))),
        ) else {
            return Err(DshError::Protocol(format!("{path}: not a memory list")));
        };
        let memories = map
            .as_ref()
            .map(|m| as_list_or_empty(m.get("memories")))
            .unwrap_or_default()
            .iter()
            .filter_map(|v| CompanionMemory::from_json(Some(v)))
            .collect();
        Ok(CompanionMemories {
            store_id: store_id.to_string(),
            revision,
            memory_revision: map
                .as_ref()
                .and_then(|m| as_int(m.get("memoryRevision")))
                .unwrap_or(0),
            memories,
        })
    }

    pub async fn companion_memories_for_migration(
        &self,
        timeout: Duration,
    ) -> DshResult<CompanionMigrationSnapshot> {
        let bridge = self.bridge()?;
        let path = format!("{DSH_GO_COMPANION_PATH}/memories");
        let response = bridge.get(&path, Some(timeout)).await?;
        if response.status_code != 200 {
            return Err(companion_http_error(&path, &response));
        }
        CompanionMigrationSnapshot::from_json(try_decode_json(&response.text()).as_ref())
    }

    pub async fn delete_migrated_companion_memory(
        &self,
        read: &CompanionMigrationSnapshot,
        id: &str,
    ) -> DshResult<CompanionMigrationSnapshot> {
        let bridge = self.bridge()?;
        let path = format!("{DSH_GO_COMPANION_PATH}/memories/delete");
        let response = bridge
            .post_json(
                &path,
                &json!({
                    "storeId": read.store_id,
                    "expectedRevision": read.revision,
                    "id": id,
                }),
                Some(Duration::from_secs(8)),
            )
            .await?;
        if response.status_code != 200 {
            return Err(companion_http_error(&path, &response));
        }
        read.after_deletion(id, try_decode_json(&response.text()).as_ref())
    }

    /// Adds `memory`, or replaces the one with its id. Returns the new
    /// revision.
    pub async fn save_companion_memory(
        &self,
        store_id: &str,
        revision: i64,
        memory: &CompanionMemory,
    ) -> DshResult<i64> {
        let bridge = self.bridge()?;
        let path = format!("{DSH_GO_COMPANION_PATH}/memories");
        let response = bridge
            .post_json(
                &path,
                &json!({
                    "storeId": store_id,
                    "expectedRevision": revision,
                    "memory": Value::Object(memory.to_write()),
                }),
                Some(Duration::from_secs(8)),
            )
            .await?;
        revision_of(&path, &response)
    }

    pub async fn delete_companion_memory(
        &self,
        store_id: &str,
        revision: i64,
        id: &str,
    ) -> DshResult<i64> {
        let bridge = self.bridge()?;
        let path = format!("{DSH_GO_COMPANION_PATH}/memories/delete");
        let response = bridge
            .post_json(
                &path,
                &json!({
                    "storeId": store_id,
                    "expectedRevision": revision,
                    "id": id,
                }),
                Some(Duration::from_secs(8)),
            )
            .await?;
        revision_of(&path, &response)
    }

    /// The bridge's process identity and this session's setting revision.
    pub async fn companion_prompt_capability(
        &self,
        session_id: &str,
    ) -> DshResult<Option<CompanionPromptCapability>> {
        let bridge = self.bridge()?;
        let path = format!("{DSH_GO_COMPANION_PATH}/prompt-capability");
        let response = bridge
            .post_json(&path, &json!({"sessionId": session_id}), None)
            .await?;
        if response.status_code != 200 {
            return Err(companion_http_error(&path, &response));
        }
        Ok(CompanionPromptCapability::from_json(
            try_decode_json(&response.text()).as_ref(),
        ))
    }
}

fn revision_of(path: &str, response: &dsh_core::connection::DshHttpResponse) -> DshResult<i64> {
    if response.status_code != 200 {
        return Err(companion_http_error(path, response));
    }
    try_decode_json(&response.text())
        .and_then(|v| v.as_object().cloned())
        .and_then(|m| as_int(m.get("revision")))
        .ok_or_else(|| DshError::Protocol(format!("{path}: no revision")))
}
