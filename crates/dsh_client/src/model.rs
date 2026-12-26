//! Domain models for the session API, ported from `packages/dsh_client`'s
//! `models.dart`. Like the Dart original, parsers are tolerant: a newer Host
//! adding fields never breaks the client, and `raw` keeps the original JSON
//! for forward compatibility.

use dsh_core::json::{as_epoch_ms, as_int, as_list_or_empty, as_map_or_empty, as_string};

/// `as_map` for `Option<&Value>` lookups: `None` when absent or not an object.
fn map_of(value: Option<&Value>) -> Option<&serde_json::Map<String, Value>> {
    match value {
        Some(Value::Object(m)) => Some(m),
        _ => None,
    }
}
use serde::Serialize;
use serde_json::Map;
use serde_json::Value;
use std::collections::HashMap;

/// Projection values (`SessionProjectionValues`): Host-folded state keyed by
/// projection name. Typed accessors cover the keys a chat UI needs; `values`
/// keeps everything else (`contextPressure`, `turnOutline`, `goal`, ...).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SessionProjections {
    pub as_of_seq: i64,
    pub values: serde_json::Map<String, Value>,
}

impl SessionProjections {
    pub fn empty() -> Self {
        SessionProjections {
            as_of_seq: -1,
            values: serde_json::Map::new(),
        }
    }

    pub fn from_json(json: Option<&Value>) -> Self {
        let map = as_map_or_empty(json);
        SessionProjections {
            as_of_seq: as_int(map.get("asOfSeq")).unwrap_or(-1),
            values: as_map_or_empty(map.get("values")).clone(),
        }
    }

    pub fn has(&self, key: &str) -> bool {
        self.values.contains_key(key)
    }

    /// The `agentTeam` projection value, when present and well-formed.
    pub fn agent_team(&self) -> Option<crate::agent_team::TeamSnapshot> {
        crate::agent_team::TeamSnapshot::from_json(self.values.get("agentTeam"))
    }

    pub fn title(&self) -> Option<&str> {
        as_string(self.values.get("title"))
    }

    pub fn agent_preset(&self) -> Option<&str> {
        as_string(self.values.get("agentPreset"))
    }

    /// Eligible failed turn/end sequence, or `None` on Hosts without the capability.
    pub fn conversation_continuation(&self) -> Option<i64> {
        let ending = as_int(self.values.get("conversationContinuation"))?;
        (ending >= 0).then_some(ending)
    }

    /// Current permission preset (`read-only`, `workspace-write`,
    /// `danger-full-access`, `auto`, or `custom`).
    pub fn permission_preset(&self) -> Option<&str> {
        as_string(map_of(self.values.get("permissions")).and_then(|m| m.get("currentValue")))
    }

    /// The agent inbox by target: `next-turn` (queued for after the running
    /// turn) and `next-step` (steering into it). Returns the raw message
    /// objects, in order.
    pub fn inbox(&self) -> std::collections::HashMap<String, Vec<Value>> {
        let inbox = self
            .values
            .get("inbox")
            .and_then(|v| v.as_object())
            .cloned()
            .unwrap_or_default();
        ["next-turn", "next-step"]
            .into_iter()
            .map(|target| {
                let messages = inbox
                    .get(target)
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                (target.to_string(), messages)
            })
            .collect()
    }

    /// Merge one `session/control` projection frame (later seq wins).
    pub fn with_value(&self, key: &str, value: Value, seq: i64) -> SessionProjections {
        if seq < self.as_of_seq {
            return self.clone();
        }
        let mut values = self.values.clone();
        values.insert(key.to_string(), value);
        SessionProjections {
            as_of_seq: seq,
            values,
        }
    }
}

/// One `session/list` row (also the payload of `api-session/added`).
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionSummary {
    pub session_id: String,
    pub updated_at_ms: i64,
    pub running: bool,
    /// No turn yet ("New session").
    pub blank: bool,
    /// The Host currently holds a live Agent for it.
    pub agent_available: bool,
    pub cwd: Option<String>,
    pub parent_session_id: Option<String>,
    /// `subagent` for child sessions; hide those from a top-level list.
    pub origin: Option<String>,
    /// Partial, possibly stale hints (`kind` cached|sequenced).
    pub projections: SessionProjections,
    pub projections_kind: Option<String>,
    pub raw: serde_json::Map<String, Value>,
}

impl SessionSummary {
    pub fn from_json(json: &Value) -> Self {
        let map = as_map_or_empty(Some(json));
        let hints = map_of(map.get("projections"));
        SessionSummary {
            session_id: as_string(map.get("sessionId")).unwrap_or("").to_string(),
            updated_at_ms: as_epoch_ms(map.get("updatedAt")).unwrap_or(0),
            running: map.get("running") == Some(&Value::Bool(true)),
            blank: map.get("blank") == Some(&Value::Bool(true)),
            agent_available: map.get("agentAvailable") == Some(&Value::Bool(true)),
            cwd: as_string(map.get("cwd")).map(str::to_string),
            parent_session_id: as_string(map.get("parentSessionId")).map(str::to_string),
            origin: as_string(map.get("origin")).map(str::to_string),
            projections: match hints {
                Some(_) => SessionProjections::from_json(map.get("projections")),
                None => SessionProjections::empty(),
            },
            projections_kind: hints.and_then(|h| as_string(h.get("kind"))).map(str::to_string),
            raw: as_map_or_empty(Some(json)).clone(),
        }
    }

    pub fn title(&self) -> Option<&str> {
        self.projections.title()
    }

    pub fn is_subagent(&self) -> bool {
        self.origin.as_deref() == Some("subagent")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionCreated {
    pub session_id: String,
    pub agent_preset: Option<String>,
}

/// Immutable storage header from the follow snapshot.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionHeader {
    pub id: String,
    /// Session format version (4 on 0.2.0-rc.2 and 0.2.1-rc.2).
    pub version: i64,
    pub created_at_ms: i64,
    pub is_seeded: bool,
    pub cwd: Option<String>,
    pub parent_session: Option<String>,
    pub origin: Option<String>,
    pub agent_preset: Option<String>,
}

impl SessionHeader {
    pub fn from_json(json: Option<&Value>) -> Self {
        let map = as_map_or_empty(json);
        SessionHeader {
            id: as_string(map.get("id")).unwrap_or("").to_string(),
            version: as_int(map.get("version")).unwrap_or(0),
            created_at_ms: as_epoch_ms(map.get("createdAt")).unwrap_or(0),
            is_seeded: map.get("isSeeded") == Some(&Value::Bool(true)),
            cwd: as_string(map.get("cwd")).map(str::to_string),
            parent_session: as_string(map.get("parentSession")).map(str::to_string),
            origin: as_string(map.get("origin")).map(str::to_string),
            agent_preset: as_string(map.get("agentPreset")).map(str::to_string),
        }
    }
}

/// One durable Session event: contiguous `seq`, epoch-ms `time`, typed `data`.
/// Kept as a typed envelope plus the raw `data` map (the Dart original
/// subclasses per type; the Rust port dispatches on `type` and keeps `data`
/// verbatim for forward compatibility).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SessionLogEvent {
    pub seq: i64,
    pub time_ms: i64,
    pub type_: String,
    /// The raw `data` object (kept for forward compatibility and debugging).
    pub data: serde_json::Map<String, Value>,
    /// Raw envelope fields beyond `seq`/`time`/`type`/`data` (e.g.
    /// `surfaceOp`, `sourceEventSeqs`).
    pub envelope: serde_json::Map<String, Value>,
}

impl SessionLogEvent {
    pub fn from_json(json: Option<&Value>) -> Self {
        let map = as_map_or_empty(json);
        let mut envelope = map.clone();
        envelope.remove("seq");
        envelope.remove("time");
        envelope.remove("type");
        envelope.remove("data");
        SessionLogEvent {
            seq: as_int(map.get("seq")).unwrap_or(-1),
            time_ms: as_epoch_ms(map.get("time")).unwrap_or(0),
            type_: as_string(map.get("type")).unwrap_or("").to_string(),
            data: as_map_or_empty(map.get("data")).clone(),
            envelope,
        }
    }

    pub fn turn(&self) -> i64 {
        as_int(self.data.get("turn")).unwrap_or(0)
    }

    pub fn step(&self) -> i64 {
        as_int(self.data.get("step")).unwrap_or(0)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct HistoryPage {
    pub events: Vec<SessionLogEvent>,
    /// Older events exist before the first one in `events`.
    pub has_more: bool,
}

/// First frame of every `session/follow` generation.
///
/// `events` is a window of the durable log ending at `cursor`; on a resync
/// (`is_resync`) merge it by `seq` into what you already have (the watcher
/// has already filled any gap since the last event it delivered). Durable
/// events after the snapshot always continue at `cursor + 1`.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionSnapshot {
    pub session_id: String,
    pub header: SessionHeader,
    /// Seq of the last durable event at the cut (`-1` for an empty log).
    pub cursor: i64,
    pub events: Vec<SessionLogEvent>,
    /// Older history exists before `events.first` (page with `history()`).
    pub has_more: bool,
    pub projections: SessionProjections,
    /// Baseline for assistant-stream revisions (each frame is +1).
    pub assistant_revision: Option<i64>,
    pub active_attempt: Option<Value>,
    pub is_resync: bool,
}

impl SessionSnapshot {
    pub fn from_json(session_id: &str, json: Option<&Value>, is_resync: bool) -> Self {
        let map = as_map_or_empty(json);
        let stream = map_of(map.get("assistantStream"));
        let attempt = stream.and_then(|s| map_of(s.get("activeAttempt")));
        SessionSnapshot {
            session_id: session_id.to_string(),
            header: SessionHeader::from_json(map.get("header")),
            cursor: as_int(map.get("cursor")).unwrap_or(-1),
            events: as_list_or_empty(map.get("records"))
                .iter()
                .filter_map(|r| map_of(Some(r)).and_then(|m| m.get("event")))
                .map(|event| SessionLogEvent::from_json(Some(event)))
                .collect(),
            has_more: map.get("hasMore") == Some(&Value::Bool(true)),
            projections: SessionProjections::from_json(map.get("projections")),
            assistant_revision: stream.and_then(|s| as_int(s.get("revision"))),
            active_attempt: attempt.cloned().map(Value::Object),
            is_resync,
        }
    }
}

/// Assistant-stream frame (`session/follow` `assistant-stream` items).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AssistantStreamFrame {
    pub revision: i64,
    pub frame: Value,
}

impl AssistantStreamFrame {
    pub fn from_frame(json: &Value) -> Self {
        let map = as_map_or_empty(Some(json));
        AssistantStreamFrame {
            revision: as_int(map.get("revision")).unwrap_or(-1),
            frame: json.clone(),
        }
    }
}

/// Everything a session watcher can deliver.
#[derive(Debug, Clone, PartialEq)]
pub enum DshEvent {
    /// A new follow epoch started; a complete snapshot is coming.
    Sync { epoch: u64 },
    /// Connection state surfaced inside `watch()` streams.
    ConnectionState {
        state: dsh_core::mux::ConnectionState,
        error: Option<dsh_core::error::DshError>,
    },
    Snapshot(Box<SessionSnapshot>),
    Log(SessionLogEvent),
    AssistantStream(AssistantStreamEvent),
    Host(dsh_core::model::HostEvent),
    /// Raw follow frame whose `type` this client does not know.
    UnknownFrame(Value),
}

/// Parses one `session/follow` item into a [`DshEvent`].
pub fn parse_follow_frame(session_id: &str, value: &Value, is_resync: bool) -> DshEvent {
    let map = map_of(Some(value));
    match map.and_then(|m| as_string(m.get("type"))) {
        Some("snapshot") => {
            DshEvent::Snapshot(Box::new(SessionSnapshot::from_json(session_id, Some(value), is_resync)))
        }
        Some("event") => {
            let event = map.and_then(|m| m.get("event"));
            DshEvent::Log(SessionLogEvent::from_json(event))
        }
        Some("assistant-stream") => {
            let frame = map.and_then(|m| m.get("frame"));
            DshEvent::AssistantStream(AssistantStreamEvent::from_frame(
                frame.unwrap_or(&Value::Null),
            ))
        }
        _ => DshEvent::UnknownFrame(value.clone()),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum PromptMode {
    /// Waits for the next turn.
    Queue,
    /// Injects into the running turn's next step.
    Steer,
}

impl PromptMode {
    pub fn wire(&self) -> &'static str {
        match self {
            PromptMode::Queue => "queue",
            PromptMode::Steer => "steer",
        }
    }
}

/// Inline image for `session/prompt` (png, jpeg, webp, gif).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PromptImage {
    pub media_type: String,
    pub base64_data: String,
    pub name: Option<String>,
}

impl PromptImage {
    pub fn from_bytes(bytes: &[u8], media_type: impl Into<String>, name: Option<String>) -> Self {
        use base64::Engine;
        PromptImage {
            media_type: media_type.into(),
            base64_data: base64::engine::general_purpose::STANDARD.encode(bytes),
            name,
        }
    }

    pub fn to_json(&self) -> serde_json::Map<String, Value> {
        let mut map = serde_json::Map::new();
        map.insert("type".into(), Value::String("image".into()));
        map.insert("mediaType".into(), Value::String(self.media_type.clone()));
        map.insert("data".into(), Value::String(self.base64_data.clone()));
        if let Some(name) = &self.name {
            map.insert("name".into(), Value::String(name.clone()));
        }
        map
    }
}

/// History window minima used by `session/follow` and `session/page`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct TurnWindow {
    pub min_messages: i64,
    pub min_turns: i64,
}

impl TurnWindow {
    pub fn to_json(&self) -> serde_json::Map<String, Value> {
        serde_json::json!({
            "minMessages": self.min_messages,
            "minTurns": self.min_turns,
        })
        .as_object()
        .cloned()
        .unwrap()
    }
}

/// The decision a client returns for an approval request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum ApprovalDecision {
    /// One-shot grant (`allowed-once`); there is no "always allow" in rc.2.
    AllowOnce,
    /// Explicit rejection (`rejected`): the tool call fails for the model.
    Reject,
    /// Let other connected clients answer (`{kind: 'next'}`). When every
    /// client passes, the request falls through to the Host's next answerer.
    Pass,
}

impl ApprovalDecision {
    pub fn wire(&self) -> &'static str {
        match self {
            ApprovalDecision::AllowOnce => "allowed-once",
            ApprovalDecision::Reject => "rejected",
            ApprovalDecision::Pass => "next",
        }
    }
}

/// `approval/request` waterfall: a sensitive tool action waits for a human.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalRequest {
    pub event_id: String,
    /// The Agent id; equal to the session id for ordinary sessions.
    pub session_id: String,
    pub tool_name: String,
    /// The exact `tool/call` being decided, when the asker had one.
    pub call_id: Option<String>,
    pub reason: Option<String>,
    /// Localized presentation text keyed by locale (`en` always present).
    pub display_reason: HashMap<String, String>,
    pub raw: serde_json::Map<String, Value>,
}

impl ApprovalRequest {
    pub fn from_waterfall(event_id: &str, agent_id: &str, request: Option<&Value>) -> Self {
        let map = as_map_or_empty(request);
        let display = as_map_or_empty(map.get("displayReason"));
        ApprovalRequest {
            event_id: event_id.to_string(),
            session_id: agent_id.to_string(),
            tool_name: as_string(map.get("toolName")).unwrap_or("tool").to_string(),
            call_id: as_string(map.get("callId")).map(str::to_string),
            reason: as_string(map.get("reason")).map(str::to_string),
            display_reason: display
                .iter()
                .filter_map(|(k, v)| match v {
                    Value::String(s) => Some((k.clone(), s.clone())),
                    _ => None,
                })
                .collect(),
            raw: map.clone(),
        }
    }

    /// Best text to show: localized display reason, else `reason`.
    pub fn describe(&self, locale: &str) -> String {
        self.display_reason
            .get(locale)
            .or_else(|| self.display_reason.get("en"))
            .cloned()
            .or_else(|| self.reason.clone())
            .unwrap_or_else(|| format!("Allow {}?", self.tool_name))
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QuestionOption {
    pub label: String,
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UserQuestion {
    pub id: String,
    pub question: String,
    /// Markdown detail (the plan text for `intent.kind == 'plan-review'`).
    pub detail: Option<String>,
    pub header: Option<String>,
    pub options: Vec<QuestionOption>,
    pub multi_select: bool,
    /// e.g. `{kind: 'plan-review', approve: '<option label>'}`.
    pub intent: Option<serde_json::Map<String, Value>>,
}

impl UserQuestion {
    pub fn from_json(json: &Value) -> Self {
        let map = as_map_or_empty(Some(json));
        UserQuestion {
            id: as_string(map.get("id")).unwrap_or("").to_string(),
            question: as_string(map.get("question")).unwrap_or("").to_string(),
            detail: as_string(map.get("detail")).map(str::to_string),
            header: as_string(map.get("header")).map(str::to_string),
            options: as_list_or_empty(map.get("options"))
                .iter()
                .map(|o| {
                    let option = as_map_or_empty(Some(o));
                    QuestionOption {
                        label: as_string(option.get("label")).unwrap_or("").to_string(),
                        description: as_string(option.get("description")).map(str::to_string),
                    }
                })
                .collect(),
            multi_select: map.get("multiSelect") == Some(&Value::Bool(true)),
            intent: map_of(map.get("intent")).cloned(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct QuestionAnswer {
    pub id: String,
    /// Selected option labels (empty when `custom` replaces a single choice).
    pub selected: Vec<String>,
    pub custom: Option<String>,
}

impl QuestionAnswer {
    pub fn to_json(&self) -> serde_json::Map<String, Value> {
        let mut map = serde_json::Map::new();
        map.insert("id".into(), Value::String(self.id.clone()));
        map.insert(
            "selected".into(),
            Value::Array(self.selected.iter().map(|s| Value::String(s.clone())).collect()),
        );
        if let Some(custom) = &self.custom {
            map.insert("custom".into(), Value::String(custom.clone()));
        }
        map
    }
}

/// `user-questions/request` waterfall (the `ask_user_question` tool).
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UserQuestionRequest {
    pub event_id: String,
    pub session_id: String,
    pub questions: Vec<UserQuestion>,
    /// Tool call the question card is keyed by.
    pub wait_call_id: Option<String>,
    /// Foreground timed wait: claim it with `userQuestions/attachWait` before
    /// counting down; unanswered it times out and becomes `continued`.
    pub timed: bool,
    pub raw: serde_json::Map<String, Value>,
}

impl UserQuestionRequest {
    pub fn from_waterfall(event_id: &str, agent_id: &str, request: Option<&Value>) -> Self {
        let map = as_map_or_empty(request);
        let wait = map_of(map.get("wait"));
        UserQuestionRequest {
            event_id: event_id.to_string(),
            session_id: agent_id.to_string(),
            questions: as_list_or_empty(map.get("questions"))
                .iter()
                .map(UserQuestion::from_json)
                .collect(),
            wait_call_id: wait.and_then(|w| as_string(w.get("callId"))).map(str::to_string),
            timed: wait.is_some_and(|w| w.get("timed") == Some(&Value::Bool(true))),
            raw: map.clone(),
        }
    }
}

/// `session/control` frames: per-session projection values for every
/// resident session (titles, running inbox, model, permissions, ...).
#[derive(Debug, Clone, PartialEq)]
pub enum SessionControlUpdate {
    /// Complete per-generation baseline; replaces previous projection state.
    Baseline(HashMap<String, SessionProjections>),
    Projection {
        session_id: String,
        key: String,
        value: Value,
        seq: i64,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct DirectoryListing {
    pub path: String,
    pub home: String,
    pub entries: Vec<DirectoryEntry>,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DirectoryEntry {
    pub name: String,
    pub path: String,
    pub hidden: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CommandResult {
    pub command_id: Option<String>,
    pub success: bool,
    pub text: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SessionSearchHit {
    pub session_id: String,
    pub snippet: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SessionSearchPage {
    pub items: Vec<SessionSearchHit>,
    pub has_more: bool,
}

// ---------------------------------------------------------------------------
// Messages and stream chunks

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MessageRole {
    System,
    Developer,
    User,
    Assistant,
    Tool,
    Unknown,
}

impl MessageRole {
    pub fn parse(value: Option<&str>) -> Self {
        match value {
            Some("system") => MessageRole::System,
            Some("developer") => MessageRole::Developer,
            Some("user") => MessageRole::User,
            Some("assistant") => MessageRole::Assistant,
            Some("tool") => MessageRole::Tool,
            _ => MessageRole::Unknown,
        }
    }
}

/// Who produced a message. For `user/message` events only `kind == 'user'`
/// is a human prompt; `runtime-context`, `skill-catalog`, reminders, goal
/// rounds etc. are synthetic context the model sees and a chat UI normally
/// hides.
#[derive(Debug, Clone, PartialEq)]
pub struct MessageSource {
    pub kind: String,
    pub raw: serde_json::Map<String, Value>,
}

impl MessageSource {
    pub fn from_json(json: Option<&Value>) -> Self {
        let map = as_map_or_empty(json);
        MessageSource {
            kind: as_string(map.get("kind")).unwrap_or("unknown").to_string(),
            raw: map.clone(),
        }
    }

    pub fn is_human(&self) -> bool {
        self.kind == "user"
    }

    /// Client `requestId` of the prompt (`session/prompt`), echoed as `rpcId`.
    pub fn request_id(&self) -> Option<&str> {
        as_string(self.raw.get("rpcId"))
    }

    pub fn provider(&self) -> Option<&str> {
        as_string(self.raw.get("provider"))
    }

    pub fn model(&self) -> Option<&str> {
        as_string(self.raw.get("model"))
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Part {
    Text(String),
    Reasoning(String),
    Image { attachment: ImageAttachment, offloaded: bool },
    File { attachment: FileAttachment },
    ToolCall {
        id: String,
        name: String,
        arguments: String,
    },
    Unknown { type_: String, raw: serde_json::Map<String, Value> },
}

impl Part {
    pub fn from_json(json: &Value) -> Self {
        let map = as_map_or_empty(Some(json));
        match as_string(map.get("type")).unwrap_or("") {
            "text" => Part::Text(as_string(map.get("text")).unwrap_or("").to_string()),
            "reasoning" => Part::Reasoning(as_string(map.get("text")).unwrap_or("").to_string()),
            "image" => Part::Image {
                attachment: ImageAttachment::from_json(map.get("attachment")),
                offloaded: map.get("offloaded") == Some(&Value::Bool(true)),
            },
            "file" => Part::File {
                attachment: FileAttachment::from_json(map.get("attachment")),
            },
            "tool-call" => Part::ToolCall {
                id: as_string(map.get("id")).unwrap_or("").to_string(),
                name: as_string(map.get("name")).unwrap_or("").to_string(),
                arguments: as_string(map.get("arguments")).unwrap_or("").to_string(),
            },
            other => Part::Unknown {
                type_: other.to_string(),
                raw: map.clone(),
            },
        }
    }

    pub fn list_from_json(json: Option<&Value>) -> Vec<Part> {
        as_list_or_empty(json).iter().map(Part::from_json).collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageAttachment {
    pub attachment_id: String,
    pub media_type: String,
    pub bytes: Option<i64>,
    pub width: Option<i64>,
    pub height: Option<i64>,
    pub name: Option<String>,
    pub raw: serde_json::Map<String, Value>,
}

impl ImageAttachment {
    pub fn from_json(json: Option<&Value>) -> Self {
        let map = as_map_or_empty(json);
        ImageAttachment {
            attachment_id: as_string(map.get("attachmentId")).unwrap_or("").to_string(),
            media_type: as_string(map.get("mediaType"))
                .unwrap_or("application/octet-stream")
                .to_string(),
            bytes: as_int(map.get("bytes")),
            width: as_int(map.get("width")),
            height: as_int(map.get("height")),
            name: as_string(map.get("name")).map(str::to_string),
            raw: map.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileAttachment {
    pub attachment_id: Option<String>,
    pub name: Option<String>,
    pub bytes: Option<i64>,
    pub raw: serde_json::Map<String, Value>,
}

impl FileAttachment {
    pub fn from_json(json: Option<&Value>) -> Self {
        let map = as_map_or_empty(json);
        FileAttachment {
            attachment_id: as_string(map.get("attachmentId")).map(str::to_string),
            name: as_string(map.get("name")).map(str::to_string),
            bytes: as_int(map.get("bytes")),
            raw: map.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Message {
    pub id: String,
    pub role: MessageRole,
    pub parts: Vec<Part>,
    pub source: MessageSource,
    /// Tool-role messages: the call this result answers.
    pub tool_call_id: Option<String>,
    pub is_error: bool,
    pub raw: serde_json::Map<String, Value>,
}

impl Message {
    pub fn from_json(json: Option<&Value>) -> Self {
        let map = as_map_or_empty(json);
        Message {
            id: as_string(map.get("id")).unwrap_or("").to_string(),
            role: MessageRole::parse(as_string(map.get("role"))),
            parts: Part::list_from_json(map.get("content")),
            source: MessageSource::from_json(map.get("source")),
            tool_call_id: as_string(map.get("toolCallId")).map(str::to_string),
            is_error: map.get("isError") == Some(&Value::Bool(true)),
            raw: map.clone(),
        }
    }

    /// Concatenated visible text (text parts only).
    pub fn text(&self) -> String {
        self.parts
            .iter()
            .filter_map(|p| match p {
                Part::Text(t) => Some(t.as_str()),
                _ => None,
            })
            .collect()
    }

    pub fn reasoning(&self) -> String {
        self.parts
            .iter()
            .filter_map(|p| match p {
                Part::Reasoning(t) => Some(t.as_str()),
                _ => None,
            })
            .collect()
    }

    pub fn tool_calls(&self) -> Vec<(&str, &str, &str)> {
        self.parts
            .iter()
            .filter_map(|p| match p {
                Part::ToolCall {
                    id, name, arguments, ..
                } => Some((id.as_str(), name.as_str(), arguments.as_str())),
                _ => None,
            })
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenUsage {
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub total_tokens: Option<i64>,
    pub cache_read_tokens: Option<i64>,
    pub cache_write_tokens: Option<i64>,
    pub reasoning_tokens: Option<i64>,
}

impl TokenUsage {
    pub fn from_json(json: Option<&Value>) -> Option<Self> {
        let map = json.and_then(|v| v.as_object())?;
        Some(TokenUsage {
            input_tokens: as_int(map.get("inputTokens")).unwrap_or(0),
            output_tokens: as_int(map.get("outputTokens")).unwrap_or(0),
            total_tokens: as_int(map.get("totalTokens")),
            cache_read_tokens: as_int(map.get("cacheReadTokens")),
            cache_write_tokens: as_int(map.get("cacheWriteTokens")),
            reasoning_tokens: as_int(map.get("reasoningTokens")),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LlmFailure {
    pub message: String,
    pub code: String,
    pub status: Option<i64>,
    pub raw: serde_json::Map<String, Value>,
}

impl LlmFailure {
    pub fn from_json(json: Option<&Value>) -> Option<Self> {
        let map = json.and_then(|v| v.as_object())?;
        Some(LlmFailure {
            message: as_string(map.get("message")).unwrap_or("").to_string(),
            code: as_string(map.get("code")).unwrap_or("UNKNOWN").to_string(),
            status: as_int(map.get("status")),
            raw: map.clone(),
        })
    }
}

/// One raw model-stream chunk (`StreamChunk`).
#[derive(Debug, Clone, PartialEq)]
pub enum StreamChunk {
    BlockStart { block_index: i64, block_type: String },
    TextDelta { block_index: i64, text: String },
    ReasoningDelta { block_index: i64, text: String },
    ToolCallDelta {
        block_index: i64,
        id: String,
        name: Option<String>,
        arguments_delta: String,
    },
    BlockEnd { block_index: i64, block: Part },
    Usage { usage: TokenUsage },
    Finish { reason: String, failure: Option<LlmFailure> },
    Unknown { raw: serde_json::Map<String, Value> },
}

impl StreamChunk {
    pub fn from_json(json: Option<&Value>) -> Self {
        let map = as_map_or_empty(json);
        let index = as_int(map.get("index")).unwrap_or(0);
        match as_string(map.get("type")).unwrap_or("") {
            "block-start" => StreamChunk::BlockStart {
                block_index: index,
                block_type: as_string(map.get("blockType")).unwrap_or("").to_string(),
            },
            "text-delta" => StreamChunk::TextDelta {
                block_index: index,
                text: as_string(map.get("text")).unwrap_or("").to_string(),
            },
            "reasoning-delta" => StreamChunk::ReasoningDelta {
                block_index: index,
                text: as_string(map.get("text")).unwrap_or("").to_string(),
            },
            "tool-call-delta" => StreamChunk::ToolCallDelta {
                block_index: index,
                id: as_string(map.get("id")).unwrap_or("").to_string(),
                name: as_string(map.get("name")).map(str::to_string),
                arguments_delta: as_string(map.get("argumentsDelta")).unwrap_or("").to_string(),
            },
            "block-end" => StreamChunk::BlockEnd {
                block_index: index,
                block: map
                    .get("block")
                    .map(Part::from_json)
                    .unwrap_or(Part::Unknown {
                        type_: String::new(),
                        raw: Map::new(),
                    }),
            },
            "usage" => StreamChunk::Usage {
                usage: TokenUsage::from_json(map.get("usage"))
                    .unwrap_or(TokenUsage {
                        input_tokens: 0,
                        output_tokens: 0,
                        total_tokens: None,
                        cache_read_tokens: None,
                        cache_write_tokens: None,
                        reasoning_tokens: None,
                    }),
            },
            "finish" => {
                let reason = as_map_or_empty(map.get("reason"));
                StreamChunk::Finish {
                    reason: as_string(reason.get("kind")).unwrap_or("unknown").to_string(),
                    failure: LlmFailure::from_json(reason.get("failure")),
                }
            }
            _ => StreamChunk::Unknown { raw: map.clone() },
        }
    }
}

/// Assistant-stream frame (`session/follow` `assistant-stream` items),
/// parsed into its three kinds.
#[derive(Debug, Clone, PartialEq)]
pub enum AssistantStreamEvent {
    Started {
        attempt_id: String,
        revision: i64,
        turn: i64,
        step: i64,
        started_after_seq: i64,
    },
    Chunk {
        attempt_id: String,
        revision: i64,
        index: i64,
        time_ms: i64,
        chunk: StreamChunk,
    },
    Ended {
        attempt_id: String,
        revision: i64,
        index: i64,
        committed: bool,
        committed_event_type: Option<String>,
        committed_seq: Option<i64>,
    },
    Unknown { raw: serde_json::Map<String, Value> },
}

impl AssistantStreamEvent {
    pub fn from_frame(json: &Value) -> Self {
        let map = as_map_or_empty(Some(json));
        let attempt_id = as_string(map.get("attemptId")).unwrap_or("").to_string();
        let revision = as_int(map.get("revision")).unwrap_or(-1);
        match as_string(map.get("type")).unwrap_or("") {
            "start" => AssistantStreamEvent::Started {
                attempt_id,
                revision,
                turn: as_int(map.get("turn")).unwrap_or(0),
                step: as_int(map.get("step")).unwrap_or(0),
                started_after_seq: as_int(map.get("startedAfterSeq")).unwrap_or(-1),
            },
            "chunk" => AssistantStreamEvent::Chunk {
                attempt_id,
                revision,
                index: as_int(map.get("index")).unwrap_or(0),
                time_ms: as_epoch_ms(map.get("time")).unwrap_or(0),
                chunk: StreamChunk::from_json(map.get("chunk")),
            },
            "end" => {
                let outcome = as_map_or_empty(map.get("outcome"));
                AssistantStreamEvent::Ended {
                    attempt_id,
                    revision,
                    index: as_int(map.get("index")).unwrap_or(0),
                    committed: outcome.get("kind") == Some(&Value::Bool(true))
                        || outcome.get("kind").and_then(Value::as_str) == Some("committed"),
                    committed_event_type: as_string(outcome.get("eventType")).map(str::to_string),
                    committed_seq: as_int(outcome.get("seq")),
                }
            }
            _ => AssistantStreamEvent::Unknown { raw: map.clone() },
        }
    }

    pub fn attempt_id(&self) -> &str {
        match self {
            AssistantStreamEvent::Started { attempt_id, .. }
            | AssistantStreamEvent::Chunk { attempt_id, .. }
            | AssistantStreamEvent::Ended { attempt_id, .. } => attempt_id,
            AssistantStreamEvent::Unknown { .. } => "",
        }
    }

    pub fn revision(&self) -> i64 {
        match self {
            AssistantStreamEvent::Started { revision, .. }
            | AssistantStreamEvent::Chunk { revision, .. }
            | AssistantStreamEvent::Ended { revision, .. } => *revision,
            AssistantStreamEvent::Unknown { .. } => -1,
        }
    }
}

/// Approval outcome recorded in `approval/decided`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalOutcome {
    AllowedOnce,
    Rejected,
    Cancelled,
    Unavailable,
    Unknown,
}

impl ApprovalOutcome {
    pub fn parse(value: Option<&Value>) -> Self {
        match value.and_then(Value::as_str) {
            Some("allowed-once") => ApprovalOutcome::AllowedOnce,
            Some("rejected") => ApprovalOutcome::Rejected,
            Some("cancelled") => ApprovalOutcome::Cancelled,
            Some("unavailable") => ApprovalOutcome::Unavailable,
            _ => ApprovalOutcome::Unknown,
        }
    }
}

/// Turn-end reason (`turn/end` event data).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurnEndReason {
    pub kind: String,
    pub error: Option<LlmFailure>,
}

impl TurnEndReason {
    pub fn from_json(json: Option<&Value>) -> Self {
        let map = as_map_or_empty(json);
        TurnEndReason {
            kind: as_string(map.get("kind")).unwrap_or("").to_string(),
            error: LlmFailure::from_json(map.get("error")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelSelection {
    pub provider: String,
    pub model: String,
    pub reasoning_effort: Option<String>,
}

impl ModelSelection {
    pub fn from_json(json: Option<&Value>) -> Option<Self> {
        let map = json.and_then(|v| v.as_object())?;
        let provider = as_string(map.get("provider"))?;
        let model = as_string(map.get("model"))?;
        Some(ModelSelection {
            provider: provider.to_string(),
            model: model.to_string(),
            reasoning_effort: as_string(map.get("reasoningEffort")).map(str::to_string),
        })
    }

    pub fn to_json(&self) -> serde_json::Map<String, Value> {
        let mut map = serde_json::Map::new();
        map.insert("provider".into(), Value::String(self.provider.clone()));
        map.insert("model".into(), Value::String(self.model.clone()));
        if let Some(effort) = &self.reasoning_effort {
            map.insert("reasoningEffort".into(), Value::String(effort.clone()));
        }
        map
    }

    pub fn same_as(&self, other: Option<&ModelSelection>) -> bool {
        other.is_some_and(|o| {
            o.provider == self.provider && o.model == self.model && o.reasoning_effort == self.reasoning_effort
        })
    }
}
