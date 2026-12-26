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
    /// `None` only for a carrier/old bridge without this route.
    pub async fn companion_prompt_capability(
        &self,
        session_id: &str,
    ) -> DshResult<Option<CompanionPromptCapability>> {
        if !self.can_reach_dsh_go() {
            return Ok(None);
        }
        let path = format!("{DSH_GO_COMPANION_PATH}/prompt-context");
        let response = self
            .bridge()?
            .get_with_query(&path, &[("sessionId", session_id)], Some(Duration::from_secs(8)))
            .await?;
        if response.status_code == 404
            && matches!(code_of(&response).as_deref(), None | Some("companion/not-found"))
        {
            return Ok(None);
        }
        Ok(Some(prompt_capability(&path, &response, session_id)?))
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

impl DshClient {
    /// Whether this carrier can reach the `/dsh-go/v1/*` bridge routes.
    pub fn can_reach_dsh_go(&self) -> bool {
        self.http_carrier().is_some()
    }

    /// `POST /dsh-go/v1/companion/events`.
    pub async fn companion_event(
        &self,
        read: &CompanionSnapshot,
        event_type: &str,
        timeout: Duration,
    ) -> DshResult<CompanionSnapshot> {
        let bridge = self.bridge()?;
        let path = format!("{DSH_GO_COMPANION_PATH}/events");
        let response = bridge
            .post_json(
                &path,
                &json!({
                    "storeId": read.store_id,
                    "expectedRevision": read.revision,
                    "type": event_type,
                }),
                Some(timeout),
            )
            .await?;
        if response.status_code != 200 {
            return Err(companion_http_error(&path, &response));
        }
        CompanionSnapshot::from_json(try_decode_json(&response.text()).as_ref())
            .ok_or_else(|| DshError::Protocol(format!("{path}: not a companion snapshot")))
    }

    /// Keep an already spoken screen line in its bound conversation, without
    /// another model request. Only a pre-admission schema refusal permits
    /// sending the original five fields to an older bridge.
    #[allow(clippy::too_many_arguments)]
    pub async fn append_companion_screen_line(
        &self,
        session_id: &str,
        id: &str,
        text: &str,
        said_at_utc: i64,
        source: &crate::model::ModelSelection,
        saw: Option<&str>,
        can_retry: &dyn Fn() -> bool,
        retry_text: &dyn Fn() -> Option<String>,
    ) -> DshResult<()> {
        if let Some(saw) = saw {
            if saw.chars().count() > 20 || saw.contains('\0') || !companion_scalar_text(saw, true) {
                return Err(DshError::Protocol("invalid saw".into()));
            }
        }
        let mut line = json!({
            "sessionId": session_id,
            "id": id,
            "text": text,
            "saidAtUtc": said_at_utc,
            "source": Value::Object(source.to_json()),
        });
        if let Some(saw) = saw.filter(|s| !s.is_empty()) {
            line["saw"] = Value::String(saw.to_string());
        }
        let mut prepare_retry = |line: &mut Value| -> bool {
            if !can_retry() {
                return false;
            }
            if let Some(words) = retry_text() {
                line["text"] = Value::String(words);
            } else {
                return false;
            }
            line.as_object_mut().map(|m| m.remove("saw"));
            true
        };
        if !self.can_reach_dsh_go() {
            // No ordinary prompt fields: an older codec must reject this
            // branch before it could admit a user message or start a model turn.
            let send = |line: Value| {
                let line = line.clone();
                async move {
                    self.rpc()
                        .call(
                            "session/prompt",
                            json!({"request": {"kind": "companion-screen-line", "fields": line}})
                                .as_object()
                                .unwrap()
                                .clone(),
                            Some(Duration::from_secs(8)),
                        )
                        .await
                }
            };
            match send(line.clone()).await {
                Ok(_) => Ok(()),
                Err(DshError::Remote(e))
                    if line.get("saw").is_some()
                        && matches!(e.code.as_str(), "gateway/arguments-invalid" | "gateway/input-invalid") =>
                {
                    if prepare_retry(&mut line) {
                        send(line).await.map(|_| ())
                    } else {
                        Err(DshError::Remote(e))
                    }
                }
                Err(e) => Err(e),
            }
        } else {
            let path = format!("{DSH_GO_COMPANION_PATH}/screen-lines");
            let mut response = self
                .bridge()?
                .post_json(&path, &line, Some(Duration::from_secs(8)))
                .await?;
            if line.get("saw").is_some()
                && response.status_code == 400
                && response.content_type == "application/json"
                && code_of(&response).as_deref() == Some("companion/invalid-request")
                && prepare_retry(&mut line)
            {
                response = self
                    .bridge()?
                    .post_json(&path, &line, Some(Duration::from_secs(8)))
                    .await?;
            }
            if response.status_code != 200 && response.status_code != 202 {
                return Err(companion_http_error(&path, &response));
            }
            if try_decode_json(&response.text())
                .and_then(|v| v.as_object().cloned())
                .and_then(|m| as_string(m.get("status")).map(str::to_string))
                .as_deref()
                == Some("dropped")
            {
                return Err(DshError::Remote(RemoteError {
                    code: "companion/screen-line-dropped".into(),
                    message: "Companion screen line was dropped".into(),
                    details: Default::default(),
                }));
            }
            Ok(())
        }
    }

    /// Bind a clean room to the phone archive before it can receive screen
    /// lines. `false` means an older bridge/engine or relay; other failures
    /// throw for caller policy.
    pub async fn bind_companion_phone_memory(
        &self,
        session_id: &str,
        archive_id: &str,
        control_revision: i64,
        history_after_seq: i64,
    ) -> DshResult<bool> {
        self.post_phone_memory_binding(
            &format!("{DSH_GO_COMPANION_PATH}/phone-memory/bind"),
            session_id,
            archive_id,
            control_revision,
            history_after_seq,
            false,
            false,
        )
        .await
    }

    /// Explicitly adopt an existing full-mode companion session into the
    /// phone archive so it can continue receiving phone memory across
    /// restarts.
    pub async fn rebind_companion_phone_memory(
        &self,
        session_id: &str,
        archive_id: &str,
        control_revision: i64,
        history_after_seq: i64,
        if_unowned: bool,
        if_owned: bool,
    ) -> DshResult<bool> {
        self.post_phone_memory_binding(
            &format!("{DSH_GO_COMPANION_PATH}/phone-memory/rebind"),
            session_id,
            archive_id,
            control_revision,
            history_after_seq,
            if_unowned,
            if_owned,
        )
        .await
    }

    async fn post_phone_memory_binding(
        &self,
        path: &str,
        session_id: &str,
        archive_id: &str,
        control_revision: i64,
        history_after_seq: i64,
        if_unowned: bool,
        if_owned: bool,
    ) -> DshResult<bool> {
        if !self.can_reach_dsh_go() {
            return Ok(false);
        }
        let expected = json!({
            "sessionId": session_id,
            "archiveId": archive_id,
            "controlRevision": control_revision,
            "historyAfterSeq": history_after_seq,
        });
        let mut payload = expected.clone();
        if if_unowned {
            payload["ifUnowned"] = Value::Bool(true);
        }
        if if_owned {
            payload["ifOwned"] = Value::Bool(true);
        }
        let response = self
            .bridge()?
            .post_json(path, &payload, Some(Duration::from_secs(8)))
            .await?;
        let code = code_of(&response);
        if (response.status_code == 404
            && matches!(code.as_deref(), None | Some("route-not-found") | Some("companion/not-found")))
            || (response.status_code == 409
                && code.as_deref() == Some("companion/phone-memory-unsupported"))
        {
            return Ok(false);
        }
        if response.status_code != 200 {
            return Err(companion_http_error(path, &response));
        }
        let body = try_decode_json(&response.text()).and_then(|v| v.as_object().cloned());
        let confirmed = response.content_type == "application/json"
            && body.as_ref().is_some_and(|body| {
                ["sessionId", "archiveId", "controlRevision", "historyAfterSeq"]
                    .iter()
                    .all(|key| body.get(*key) == expected.get(*key))
            });
        if !confirmed {
            return Err(DshError::Protocol(
                "Unconfirmed companion phone memory binding".into(),
            ));
        }
        Ok(true)
    }

    /// Restore a replaced companion session without changing the Host
    /// default.
    pub async fn restore_companion_session_model(
        &self,
        session_id: &str,
        model: &crate::model::ModelSelection,
    ) -> DshResult<()> {
        if self.can_reach_dsh_go() {
            let path = format!("{DSH_GO_COMPANION_PATH}/restore-model");
            let response = self
                .bridge()?
                .post_json(
                    &path,
                    &json!({"sessionId": session_id, "model": Value::Object(model.to_json())}),
                    None,
                )
                .await?;
            if response.status_code == 200 {
                let body = try_decode_json(&response.text()).and_then(|v| v.as_object().cloned());
                let confirmed = body.as_ref().is_some_and(|body| {
                    body.get("sessionId").and_then(Value::as_str) == Some(session_id)
                        && crate::model::ModelSelection::from_json(body.get("model"))
                            .is_some_and(|selected| selected.same_as(Some(model)))
                });
                if confirmed {
                    return Ok(());
                }
                return Err(DshError::Protocol(
                    "Unconfirmed companion model restoration".into(),
                ));
            }
            if response.status_code != 404
                || !matches!(code_of(&response).as_deref(), None | Some("companion/not-found"))
            {
                return Err(companion_http_error(&path, &response));
            }
        }
        let Some(projection) = self.projections(session_id).await? else {
            return Err(DshError::Remote(RemoteError {
                code: "session/not-found".into(),
                message: "Missing companion session".into(),
                details: Default::default(),
            }));
        };
        let next_model = projection
            .values
            .get("nextModel")
            .and_then(|v| crate::model::ModelSelection::from_json(Some(v)));
        if next_model.as_ref().is_some_and(|selected| selected.same_as(Some(model))) {
            return Ok(());
        }
        Err(DshError::Remote(RemoteError {
            code: "companion/model-restore-unavailable".into(),
            message: "Select the previous model on this host".into(),
            details: Default::default(),
        }))
    }

    /// Send the pure App plan's update, then prompt with the SAME requestId.
    /// Retry an uncertain HTTP outcome with identical bytes/id; never a new
    /// id. The acknowledgement prepares context; it is not a human
    /// user/message commit and must not consume the App's local event
    /// snapshot.
    pub async fn prepare_companion_prompt_context(
        &self,
        update: &Map<String, Value>,
    ) -> DshResult<CompanionPromptCapability> {
        if !self.can_reach_dsh_go() {
            return Err(DshError::Protocol("Companion context needs an HTTP bridge".into()));
        }
        let path = format!("{DSH_GO_COMPANION_PATH}/prompt-context");
        let response = self
            .bridge()?
            .post_json(&path, &Value::Object(update.clone()), Some(Duration::from_secs(8)))
            .await?;
        let session_id = as_string(update.get("sessionId")).unwrap_or("");
        let value = prompt_capability(&path, &response, session_id)?;
        if value.instance_id != as_string(update.get("instanceId")).unwrap_or("") {
            return Err(DshError::Protocol(
                "Companion context acknowledgement is from another instance".into(),
            ));
        }
        Ok(value)
    }
}

fn code_of(response: &dsh_core::connection::DshHttpResponse) -> Option<String> {
    try_decode_json(&response.text())
        .and_then(|v| v.as_object().cloned())
        .and_then(|m| m.get("error").and_then(|v| v.as_object().cloned()))
        .and_then(|e| as_string(e.get("code")).map(str::to_string))
}

fn prompt_capability(
    path: &str,
    response: &dsh_core::connection::DshHttpResponse,
    session_id: &str,
) -> DshResult<CompanionPromptCapability> {
    if response.status_code != 200 {
        return Err(companion_http_error(path, response));
    }
    let value = CompanionPromptCapability::from_json(try_decode_json(&response.text()).as_ref());
    if response.content_type != "application/json" || value.is_none() || value.as_ref().unwrap().session_id != session_id {
        return Err(DshError::Protocol(format!("{path}: not a companion prompt capability")));
    }
    Ok(value.unwrap())
}

fn companion_scalar_text(text: &str, _controls: bool) -> bool {
    !text.chars().any(|c| matches!(c, '\u{0}'..='\u{1f}' | '\u{7f}'))
        && !text.trim().is_empty()
}

/// Ownership captured when a synchronized session/follow subscription accepts
/// events, before any asynchronous UI delivery. Never construct a new scope
/// to label a late event from an old subscription. `session_scope` is the
/// App's actual target/watch identity, replaced on mode/target changes
/// (also A→B→A).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompanionPromptScope {
    pub generation: dsh_core::mux::MuxGeneration,
    pub follow_epoch: u64,
    /// The App's target/watch identity token.
    pub session_scope: String,
    pub instance_id: String,
    pub session_id: String,
}

impl CompanionPromptScope {
    /// Whether this scope still owns the live subscription: the follow
    /// epoch is current and the mux generation matches.
    pub fn is_current(&self, current_generation: &dsh_core::mux::MuxGeneration, current_follow_epoch: u64) -> bool {
        self.follow_epoch == current_follow_epoch && self.generation == *current_generation
    }

    fn same_as(&self, other: &CompanionPromptScope) -> bool {
        self.generation == other.generation
            && self.follow_epoch == other.follow_epoch
            && self.session_scope == other.session_scope
            && self.instance_id == other.instance_id
            && self.session_id == other.session_id
    }
}

/// Matches one prepared event snapshot to the Host's durable human commit.
/// This does not subscribe, send, or consume anything. Supply events from the
/// synchronized session/follow log (or its validated snapshot), not inbox or
/// optimistic UI messages. POST ACK and prompt/chat.send success only mean
/// preparation/acceptance and cannot call this path as a commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompanionPromptCommit {
    pub scope: CompanionPromptScope,
    pub request_id: String,
    pub event_ids: Vec<String>,
}

fn prompt_identity(value: &str) -> bool {
    !value.is_empty()
        && value.chars().count() <= 128
        && !value.bytes().any(|b| b < 0x20 || b == 0x7f)
}

impl CompanionPromptCommit {
    pub fn new(scope: CompanionPromptScope, request_id: &str, event_ids: Vec<String>) -> Option<Self> {
        if !prompt_identity(&scope.instance_id)
            || !prompt_identity(&scope.session_id)
            || !prompt_identity(request_id)
            || event_ids.len() > 8
            || event_ids.iter().any(|id| !prompt_identity(id))
            || event_ids.iter().collect::<std::collections::HashSet<_>>().len() != event_ids.len()
        {
            return None;
        }
        Some(CompanionPromptCommit {
            scope,
            request_id: request_id.to_string(),
            event_ids,
        })
    }

    /// `from` belongs to the original event callback; `current` is the
    /// current selected target. A typed user/message alone carries no
    /// session identity, so both ownership proofs are required.
    pub fn committed_event_ids(
        &self,
        event: &crate::model::DshEvent,
        from: &CompanionPromptScope,
        current: &CompanionPromptScope,
        current_generation: &dsh_core::mux::MuxGeneration,
        current_follow_epoch: u64,
    ) -> Vec<String> {
        let crate::model::DshEvent::Log(log) = event else {
            return Vec::new();
        };
        if log.type_ != "user/message" || log.seq < 0 {
            return Vec::new();
        }
        let message = crate::model::Message::from_json(Some(&serde_json::Value::Object(log.data.clone())));
        if message.role != crate::model::MessageRole::User
            || message.source.kind != "user"
            || message.source.raw.contains_key("principal")
            || message.source.request_id() != Some(self.request_id.as_str())
        {
            return Vec::new();
        }
        if !self.scope.same_as(from)
            || !self.scope.same_as(current)
            || !self.scope.is_current(current_generation, current_follow_epoch)
        {
            return Vec::new();
        }
        // Queue edits legitimately change text while preserving rpcId and
        // the physical-event snapshot. Text comparison would discard that
        // receipt.
        self.event_ids.clone()
    }
}
