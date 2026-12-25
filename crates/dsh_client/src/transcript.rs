//! Folds [`DshEvent`]s from `DshClient::watch` into renderable chat items.
//!
//! Feed every event to [`ChatTranscript::apply`] and render
//! [`ChatTranscript::items`]. Durable events are merged by `seq` (so resync
//! snapshots and older history pages are idempotent); live assistant-stream
//! frames become a streaming draft that is replaced by the durable
//! `assistant/message` when it lands.
//!
//! Ported from `packages/dsh_client`'s `transcript.dart`. The `TurnTrace`
//! timing view and `SessionLogView` epoch tracking are not ported yet.

use crate::model::*;
use dsh_core::json::{as_int, as_string};
use dsh_core::model::HostEvent;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};

#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq)]
pub enum ChatItem {
    User(UserChatItem),
    Assistant(AssistantChatItem),
    Tool(ToolChatItem),
    Notice(NoticeChatItem),
}

impl ChatItem {
    pub fn key(&self) -> String {
        match self {
            ChatItem::User(item) => format!("u{}", item.seq),
            ChatItem::Assistant(item) => item.row_key.clone().unwrap_or_else(|| item.id.clone()),
            ChatItem::Tool(item) => {
                if item.name == "mcp__phone__task" {
                    if let Some(seq) = item.seq {
                        format!("phone-call:{seq}:{}", item.call_id)
                    } else {
                        format!("t{}", item.call_id)
                    }
                } else if let Some(call_seq) = item.call_seq {
                    format!("tool-call:{call_seq}:{}", item.call_id)
                } else {
                    format!("t{}", item.call_id)
                }
            }
            ChatItem::Notice(item) => format!("n{}", item.seq),
        }
    }
}

/// What the person typed (plus images/files).
#[derive(Debug, Clone, PartialEq)]
pub struct UserChatItem {
    pub seq: i64,
    pub time_ms: i64,
    pub text: String,
    pub images: Vec<ImageAttachment>,
    pub files: Vec<FileAttachment>,
    /// Matches the `requestId` returned by `DshClient::prompt` (optimistic echo).
    pub request_id: Option<String>,
    pub source_kind: String,
}

/// Assistant text + reasoning of one step (tool calls follow as
/// [`ToolChatItem`]s).
#[derive(Debug, Clone, PartialEq)]
pub struct AssistantChatItem {
    /// `a<seq>` for durable messages, `d<attemptId>` for live drafts.
    pub id: String,
    /// `m<turn>.<step>`, shared by a draft and the message it commits to, so
    /// the row keeps its widget state.
    pub row_key: Option<String>,
    pub seq: Option<i64>,
    pub time_ms: Option<i64>,
    pub text: String,
    pub reasoning: String,
    /// Still receiving deltas.
    pub streaming: bool,
    /// The turn was cancelled mid-stream; `text` is the delivered prefix.
    pub interrupted: bool,
    /// The committed message contains explicitly marked final-answer text.
    pub is_final_answer: bool,
    /// An already spoken companion screen line committed without another
    /// model request.
    pub screen_line: bool,
    pub usage: Option<TokenUsage>,
    pub model: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolStatus {
    /// Arguments are still streaming from the model.
    Streaming,
    /// Dispatched, no result yet.
    Running,
    /// An `approval/request` for this call is waiting for an answer.
    AwaitingApproval,
    Succeeded,
    Failed,
    /// The approval was rejected/cancelled/unavailable.
    Denied,
    /// The turn ended before a result arrived.
    Cancelled,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ToolChatItem {
    pub call_id: String,
    pub name: String,
    /// Raw JSON arguments (possibly partial while `status` is streaming).
    pub arguments: String,
    pub status: ToolStatus,
    pub seq: Option<i64>,
    /// The actual `tool/call` event, distinct even when the provider reuses
    /// an ID. `None` before dispatch or when an item is constructed without
    /// a call event.
    pub call_seq: Option<i64>,
    pub phone_run_id: Option<String>,
    pub result_parts: Vec<Part>,
    pub failure: Option<LlmFailure>,
    pub approval_outcome: Option<ApprovalOutcome>,
    /// Answer this with `DshClient::respond_approval` to unblock the call.
    pub pending_approval: Option<ApprovalRequest>,
    pub meta: Option<Value>,
}

impl ToolChatItem {
    pub fn result_text(&self) -> String {
        self.result_parts
            .iter()
            .filter_map(|p| match p {
                Part::Text(t) => Some(t.as_str()),
                _ => None,
            })
            .collect()
    }
}

/// Turn-level notices: errors, cancellation, retries, max-tokens.
#[derive(Debug, Clone, PartialEq)]
pub struct NoticeChatItem {
    pub seq: i64,
    /// `error`, `aborted`, `blocked`, `max-tokens`, `retry`, `interrupted`.
    pub kind: String,
    pub text: String,
    pub failure: Option<LlmFailure>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct QueuedPrompt {
    pub message: Message,
    pub steering: bool,
}

pub struct ChatTranscript {
    pub show_synthetic_user_messages: bool,
    log: BTreeMap<i64, SessionLogEvent>,
    drafts: HashMap<String, Draft>,
    approvals: HashMap<String, ApprovalRequest>,
    questions: HashMap<String, UserQuestionRequest>,
    inbox: HashMap<String, Vec<Message>>,
    durable: Option<Vec<ChatItem>>,
    items_cache: Option<Vec<ChatItem>>,
    durable_fold: Option<DurableFold>,
    durable_tail: Vec<SessionLogEvent>,
    derived_running: Option<bool>,
    header: Option<SessionHeader>,
    title: Option<String>,
    pub cursor: i64,
    pub has_more_history: bool,
    pub connection_state: Option<dsh_core::mux::ConnectionState>,
    pub projections: SessionProjections,
    running_override: Option<bool>,
}

impl ChatTranscript {
    pub fn new(show_synthetic_user_messages: bool) -> Self {
        ChatTranscript {
            show_synthetic_user_messages,
            log: BTreeMap::new(),
            drafts: HashMap::new(),
            approvals: HashMap::new(),
            questions: HashMap::new(),
            inbox: HashMap::new(),
            durable: None,
            items_cache: None,
            durable_fold: None,
            durable_tail: Vec::new(),
            derived_running: None,
            header: None,
            title: None,
            cursor: -1,
            has_more_history: false,
            connection_state: None,
            projections: SessionProjections::empty(),
            running_override: None,
        }
    }

    pub fn title(&self) -> Option<&str> {
        self.title.as_deref().or_else(|| self.projections.title())
    }

    pub fn oldest_seq(&self) -> Option<i64> {
        self.log.keys().next().copied()
    }

    pub fn newest_seq(&self) -> Option<i64> {
        self.log.keys().next_back().copied()
    }

    pub fn pending_approvals(&self) -> &HashMap<String, ApprovalRequest> {
        &self.approvals
    }

    pub fn pending_questions(&self) -> &HashMap<String, UserQuestionRequest> {
        &self.questions
    }

    /// Prompts accepted by the Host but not yet in the transcript: steering
    /// messages (picked up at the running turn's next step) first, then those
    /// queued for the next turn.
    pub fn inbox(&self) -> Vec<QueuedPrompt> {
        let mut out = Vec::new();
        for message in self.inbox.get("next-step").cloned().unwrap_or_default() {
            out.push(QueuedPrompt {
                message,
                steering: true,
            });
        }
        for message in self.inbox.get("next-turn").cloned().unwrap_or_default() {
            out.push(QueuedPrompt {
                message,
                steering: false,
            });
        }
        out
    }

    /// Whether a turn is in progress (Host status when known, else derived).
    pub fn running(&mut self) -> bool {
        if let Some(override_) = self.running_override {
            return override_;
        }
        if let Some(cached) = self.derived_running {
            return cached;
        }
        let mut last_start: Option<i64> = None;
        let mut last_end: Option<i64> = None;
        for event in self.log.values() {
            match event.type_.as_str() {
                "turn/start" | "step/start" => last_start = Some(event.seq),
                "turn/end" => last_end = Some(event.seq),
                _ => {}
            }
        }
        let running = last_start.is_some_and(|start| last_end.is_none_or(|end| end < start));
        self.derived_running = Some(running);
        running
    }

    pub fn items(&mut self) -> Vec<ChatItem> {
        if let Some(items) = &self.items_cache {
            return items.clone();
        }
        let durable = self.build();
        let mut items = durable.clone();
        // Streaming drafts append after the durable prefix.
        let mut drafts: Vec<&Draft> = self.drafts.values().collect();
        drafts.sort_by_key(|d| d.started_after_seq);
        for draft in drafts {
            if draft.streaming {
                items.push(ChatItem::Assistant(draft.to_item()));
            }
        }
        self.items_cache = Some(items.clone());
        items
    }

    pub fn apply(&mut self, event: &DshEvent) -> bool {
        match event {
            DshEvent::Snapshot(snapshot) => {
                if !snapshot.is_resync {
                    self.log.clear();
                }
                self.header = Some(snapshot.header.clone());
                self.projections = snapshot.projections.clone();
                self.inbox = inbox_from_projections(&self.projections);
                self.cursor = snapshot.cursor;
                if !snapshot.is_resync {
                    self.has_more_history = snapshot.has_more;
                }
                self.drafts.clear();
                self.running_override = None;
                for e in &snapshot.events {
                    self.log.insert(e.seq, e.clone());
                }
                self.recompute_title();
                if let Some(attempt) = &snapshot.active_attempt {
                    if let Some(draft) = draft_from_attempt(attempt) {
                        self.drafts.insert(draft.attempt_id.clone(), draft);
                    }
                }
                self.log_changed(None);
                true
            }
            DshEvent::Log(log) => {
                let previous_last = self.log.keys().next_back().copied();
                let appended = previous_last.is_none_or(|last| log.seq > last);
                let fresh = log.seq > self.cursor;
                self.log.insert(log.seq, log.clone());
                if fresh {
                    self.cursor = log.seq;
                }
                match log.type_.as_str() {
                    "agent/inbox/spliced" if fresh => self.splice_inbox(log),
                    "session/title" => self.recompute_title(),
                    "turn/start" => self.running_override = Some(true),
                    "turn/end" => self.running_override = Some(false),
                    "assistant/message" | "assistant/attempt" => {
                        let turn = log.turn();
                        let step = log.step();
                        self.drafts.retain(|_, d| {
                            !(d.turn == turn && d.step == step && d.started_after_seq < log.seq)
                        });
                        self.items_cache = None;
                    }
                    _ => {}
                }
                self.log_changed(if appended { Some(log.clone()) } else { None });
                true
            }
            DshEvent::AssistantStream(frame) => {
                match frame {
                    AssistantStreamEvent::Started {
                        attempt_id,
                        turn,
                        step,
                        started_after_seq,
                        ..
                    } => {
                        self.drafts.insert(
                            attempt_id.clone(),
                            Draft::new(attempt_id.clone(), *turn, *step, *started_after_seq),
                        );
                        self.items_cache = None;
                        true
                    }
                    AssistantStreamEvent::Chunk {
                        attempt_id,
                        index,
                        chunk,
                        ..
                    } => {
                        let Some(draft) = self.drafts.get_mut(attempt_id) else {
                            return false;
                        };
                        if *index < draft.next_index {
                            return false;
                        }
                        draft.apply_chunk(chunk);
                        draft.next_index = index + 1;
                        self.items_cache = None;
                        true
                    }
                    AssistantStreamEvent::Ended {
                        attempt_id,
                        committed,
                        committed_seq,
                        ..
                    } => {
                        let Some(draft) = self.drafts.get_mut(attempt_id) else {
                            return false;
                        };
                        if !committed
                            || committed_seq.is_some_and(|seq| self.log.contains_key(&seq))
                        {
                            self.drafts.remove(attempt_id);
                        } else {
                            draft.streaming = false;
                        }
                        self.items_cache = None;
                        true
                    }
                    AssistantStreamEvent::Unknown { .. } => false,
                }
            }
            DshEvent::Host(HostEvent::ApprovalRequested {
                event_id,
                agent_id,
                request,
            }) => {
                self.approvals.insert(
                    event_id.clone(),
                    ApprovalRequest::from_waterfall(event_id, agent_id, Some(request)),
                );
                self.durable = None;
                self.items_cache = None;
                true
            }
            DshEvent::Host(HostEvent::UserQuestionRequested {
                event_id,
                agent_id,
                request,
            }) => {
                self.questions.insert(
                    event_id.clone(),
                    UserQuestionRequest::from_waterfall(event_id, agent_id, Some(request)),
                );
                true
            }
            DshEvent::Host(HostEvent::RequestCancelled { event_id }) => {
                if self.approvals.remove(event_id).is_some() {
                    self.durable = None;
                    self.items_cache = None;
                    return true;
                }
                if self.questions.remove(event_id).is_some() {
                    self.durable = None;
                    self.items_cache = None;
                    return true;
                }
                false
            }
            DshEvent::Host(HostEvent::SessionStatus { running, .. }) => {
                self.running_override = Some(*running);
                true
            }
            DshEvent::ConnectionState { state, .. } => {
                self.connection_state = Some(*state);
                true
            }
            _ => false,
        }
    }

    fn splice_inbox(&mut self, event: &SessionLogEvent) {
        let Some(target) = event.data.get("target").and_then(Value::as_str) else {
            return;
        };
        let start = event.data.get("start").and_then(Value::as_i64).unwrap_or(0) as usize;
        let removed_count = event
            .data
            .get("removedCount")
            .and_then(Value::as_i64)
            .unwrap_or(0) as usize;
        let inserted: Vec<Message> = event
            .data
            .get("inserted")
            .and_then(Value::as_array)
            .map(|list| list.iter().map(|v| Message::from_json(Some(v))).collect())
            .unwrap_or_default();
        let mut list = self.inbox.get(target).cloned().unwrap_or_default();
        let start = start.min(list.len());
        let end = (start + removed_count).min(list.len());
        list.splice(start..end, inserted);
        self.inbox.insert(target.to_string(), list);
    }

    /// Merges an older page from `DshClient::history(before_seq: oldest_seq)`.
    pub fn prepend_history(&mut self, page: &HistoryPage) {
        for e in &page.events {
            self.log.insert(e.seq, e.clone());
        }
        self.has_more_history = page.has_more;
        self.recompute_title();
        self.log_changed(None);
    }

    /// Latest `session/title` in the merged log wins; else the projection.
    fn recompute_title(&mut self) {
        self.title = None;
        for e in self.log.values() {
            if e.type_ == "session/title" {
                self.title = e.data.get("title").and_then(Value::as_str).map(str::to_string);
            }
        }
    }

    fn log_changed(&mut self, appended: Option<SessionLogEvent>) {
        self.derived_running = None;
        self.durable = None;
        self.items_cache = None;
        if let Some(event) = appended {
            self.durable_tail.push(event);
        } else {
            self.durable_fold = None;
            self.durable_tail.clear();
        }
    }

    fn build(&mut self) -> Vec<ChatItem> {
        if let Some(durable) = &self.durable {
            return durable.clone();
        }
        let fold = match self.durable_fold.take() {
            Some(mut fold) => {
                for event in std::mem::take(&mut self.durable_tail) {
                    fold.apply(&event);
                }
                fold
            }
            None => {
                let mut fold = DurableFold::new(self.show_synthetic_user_messages);
                for event in self.log.values() {
                    fold.apply(event);
                }
                fold
            }
        };
        let items = fold.build(self.approvals.values());
        self.durable_fold = Some(fold);
        self.durable = Some(items.clone());
        items
    }
}

fn inbox_from_projections(projections: &SessionProjections) -> HashMap<String, Vec<Message>> {
    let mut inbox = HashMap::new();
    for target in ["next-turn", "next-step"] {
        let messages = projections
            .values
            .get("inbox")
            .and_then(|v| v.as_object())
            .and_then(|m| m.get(target))
            .and_then(Value::as_array)
            .map(|list| list.iter().map(|v| Message::from_json(Some(v))).collect())
            .unwrap_or_default();
        inbox.insert(target.to_string(), messages);
    }
    inbox
}

fn draft_from_attempt(attempt: &Value) -> Option<Draft> {
    let map = attempt.as_object()?;
    let draft = Draft::new(
        as_string(map.get("attemptId")).unwrap_or("").to_string(),
        as_int(map.get("turn")).unwrap_or(0),
        as_int(map.get("step")).unwrap_or(0),
        as_int(map.get("startedAfterSeq")).unwrap_or(-1),
    );
    Some(draft)
}

struct Draft {
    attempt_id: String,
    turn: i64,
    step: i64,
    started_after_seq: i64,
    next_index: i64,
    streaming: bool,
    text: String,
    reasoning: String,
    usage: Option<TokenUsage>,
}

impl Draft {
    fn new(attempt_id: String, turn: i64, step: i64, started_after_seq: i64) -> Self {
        Draft {
            attempt_id,
            turn,
            step,
            started_after_seq,
            next_index: 0,
            streaming: true,
            text: String::new(),
            reasoning: String::new(),
            usage: None,
        }
    }

    fn apply_chunk(&mut self, chunk: &StreamChunk) {
        match chunk {
            StreamChunk::TextDelta { text, .. } => self.text.push_str(text),
            StreamChunk::ReasoningDelta { text, .. } => self.reasoning.push_str(text),
            StreamChunk::Usage { usage } => self.usage = Some(usage.clone()),
            _ => {}
        }
    }

    fn to_item(&self) -> AssistantChatItem {
        AssistantChatItem {
            id: format!("d{}", self.attempt_id),
            row_key: Some(format!("m{}.{}", self.turn, self.step)),
            seq: None,
            time_ms: None,
            text: self.text.clone(),
            reasoning: self.reasoning.clone(),
            streaming: self.streaming,
            interrupted: false,
            is_final_answer: false,
            screen_line: false,
            usage: self.usage.clone(),
            model: None,
        }
    }
}

struct DurableFold {
    show_synthetic: bool,
    items: Vec<DurableItem>,
    tools: HashMap<String, ToolBuilder>,
    calls_by_seq: HashMap<i64, ToolBuilder>,
    split_call_ids: HashSet<String>,
    approval_calls: HashMap<String, (String, Option<ToolBuilder>)>,
    message_keys: HashSet<String>,
    unresolved: HashSet<usize>,
}

#[derive(Clone)]
#[allow(clippy::large_enum_variant)]
enum DurableItem {
    Chat(ChatItem),
    ToolPlaceholder(usize),
}

struct ToolBuilder {
    id: usize,
    call_id: String,
    name: String,
    arguments: String,
    seq: i64,
    phone_run_id: Option<String>,
    call_seq: Option<i64>,
    dispatched: bool,
    approval_asked: bool,
    turn_ended: bool,
    approval_outcome: Option<ApprovalOutcome>,
    result: Option<SessionLogEvent>,
}

impl DurableFold {
    fn new(show_synthetic: bool) -> Self {
        DurableFold {
            show_synthetic,
            items: Vec::new(),
            tools: HashMap::new(),
            calls_by_seq: HashMap::new(),
            split_call_ids: HashSet::new(),
            approval_calls: HashMap::new(),
            message_keys: HashSet::new(),
            unresolved: HashSet::new(),
        }
    }

    fn tool(&mut self, call_id: &str, name: &str, arguments: &str, seq: i64, start: bool) -> ToolBuilder {
        if let Some(previous) = self.tools.get(call_id) {
            if !(start && previous.dispatched) {
                return previous.clone();
            }
            self.split_call_ids.insert(call_id.to_string());
        }
        let builder = ToolBuilder {
            id: self.tools.len(),
            call_id: call_id.to_string(),
            name: name.to_string(),
            arguments: arguments.to_string(),
            seq,
            phone_run_id: None,
            call_seq: None,
            dispatched: false,
            approval_asked: false,
            turn_ended: false,
            approval_outcome: None,
            result: None,
        };
        self.tools.insert(call_id.to_string(), builder.clone());
        self.items.push(DurableItem::ToolPlaceholder(builder.id));
        self.unresolved.insert(builder.id);
        builder
    }

    fn approval_owner(&self, call_id: &str) -> Option<ToolBuilder> {
        if !self.split_call_ids.contains(call_id) {
            return self.tools.get(call_id).cloned();
        }
        self.unresolved
            .iter()
            .filter_map(|id| self.tools.values().find(|b| b.id == *id))
            .find(|b| b.call_id == call_id)
            .cloned()
    }

    fn apply(&mut self, event: &SessionLogEvent) {
        match event.type_.as_str() {
            "user/message" => {
                let message = Message::from_json(Some(&Value::Object(event.data.clone())));
                let human = message.source.is_human();
                if !human && !self.show_synthetic {
                    return;
                }
                self.items.push(DurableItem::Chat(ChatItem::User(UserChatItem {
                    seq: event.seq,
                    time_ms: event.time_ms,
                    text: message.text(),
                    images: message
                        .parts
                        .iter()
                        .filter_map(|p| match p {
                            Part::Image { attachment, .. } => Some(attachment.clone()),
                            _ => None,
                        })
                        .collect(),
                    files: message
                        .parts
                        .iter()
                        .filter_map(|p| match p {
                            Part::File { attachment } => Some(attachment.clone()),
                            _ => None,
                        })
                        .collect(),
                    request_id: message.source.request_id().map(str::to_string),
                    source_kind: message.source.kind.clone(),
                })));
            }
            "assistant/message" => {
                let message = Message::from_json(event.data.get("message"));
                let text = message.text();
                let reasoning = message.reasoning();
                let screen_line = message.id.starts_with("screen:");
                let said_at = if screen_line {
                    as_int(event.data.get("saidAtUtc"))
                } else {
                    None
                };
                let interrupted = event.data.get("interrupted") == Some(&Value::Bool(true));
                if !text.trim().is_empty() || !reasoning.trim().is_empty() || interrupted {
                    let row_key = format!("m{}.{}", event.turn(), event.step());
                    let usage = TokenUsage::from_json(event.data.get("usage"));
                    self.items.push(DurableItem::Chat(ChatItem::Assistant(AssistantChatItem {
                        id: format!("a{}", event.seq),
                        row_key: if self.message_keys.insert(row_key.clone()) {
                            Some(row_key)
                        } else {
                            None
                        },
                        seq: Some(event.seq),
                        time_ms: Some(said_at.unwrap_or(event.time_ms)),
                        text,
                        reasoning,
                        streaming: false,
                        interrupted,
                        is_final_answer: false,
                        screen_line,
                        usage,
                        model: message.source.model().map(str::to_string),
                    })));
                }
                for (id, name, arguments) in message.tool_calls() {
                    self.tool(id, name, arguments, event.seq, true);
                }
            }
            "tool/call" => {
                let mut builder = self.tool(
                    as_string(event.data.get("callId")).unwrap_or(""),
                    as_string(event.data.get("name")).unwrap_or(""),
                    as_string(event.data.get("arguments")).unwrap_or(""),
                    event.seq,
                    true,
                );
                builder.dispatched = true;
                builder.call_seq = Some(event.seq);
                if builder.name == "mcp__phone__task" {
                    builder.phone_run_id = as_string(event.data.get("phoneRunId")).map(str::to_string);
                }
                self.calls_by_seq.insert(event.seq, builder.clone());
                if let Some(existing) = self.tools.get_mut(&builder.call_id) {
                    existing.dispatched = true;
                    existing.call_seq = Some(event.seq);
                    existing.phone_run_id = builder.phone_run_id.clone();
                }
            }
            "tool/result" => {
                let is_replacement = event
                    .envelope
                    .get("surfaceOp")
                    .and_then(|v| v.as_object())
                    .and_then(|m| m.get("op"))
                    .and_then(Value::as_str)
                    == Some("replace");
                if is_replacement {
                    return;
                }
                let call_seq = event
                    .envelope
                    .get("sourceEventSeqs")
                    .and_then(Value::as_array)
                    .and_then(|list| list.first())
                    .and_then(Value::as_i64)
                    .filter(|n| *n >= 0);
                let call_id = as_string(event.data.get("callId")).unwrap_or("");
                let referenced = call_seq.and_then(|seq| self.calls_by_seq.get(&seq).cloned());
                if let Some(referenced) = &referenced {
                    if referenced.call_id != call_id {
                        return;
                    }
                }
                let current = self.tools.get(call_id).cloned();
                if referenced.is_none()
                    && current.as_ref().is_some_and(|b| {
                        b.phone_run_id.is_some() || (call_seq.is_some() && current.is_some())
                    })
                {
                    return;
                }
                let mut builder = referenced.unwrap_or_else(|| self.tool(call_id, "tool", "", event.seq, false));
                builder.result = Some(event.clone());
                builder.dispatched = true;
                self.unresolved.remove(&builder.id);
                if let Some(existing) = self.tools.get_mut(call_id) {
                    existing.result = Some(event.clone());
                    existing.dispatched = true;
                }
            }
            "approval/asked" => {
                if let Some(call_id) = as_string(event.data.get("callId")) {
                    let owner = self.approval_owner(call_id);
                    self.approval_calls.insert(
                        as_string(event.data.get("id")).unwrap_or("").to_string(),
                        (call_id.to_string(), owner.clone()),
                    );
                    if let Some(owner) = owner {
                        if let Some(existing) = self.tools.get_mut(&owner.call_id) {
                            existing.approval_asked = true;
                        }
                    }
                }
            }
            "approval/decided" => {
                let approval_id = as_string(event.data.get("id")).unwrap_or("");
                if let Some((call_id, owner)) = self.approval_calls.get(approval_id).cloned() {
                    let owner = owner.or_else(|| {
                        if self.split_call_ids.contains(&call_id) {
                            None
                        } else {
                            self.tools.get(&call_id).cloned()
                        }
                    });
                    if let Some(owner) = owner {
                        if let Some(existing) = self.tools.get_mut(&owner.call_id) {
                            existing.approval_outcome =
                                Some(ApprovalOutcome::parse(event.data.get("outcome")));
                        }
                    }
                }
            }
            "turn/end" => {
                for id in self.unresolved.clone() {
                    if let Some(builder) = self.tools.values_mut().find(|b| b.id == id) {
                        builder.turn_ended = true;
                    }
                }
                self.unresolved.clear();
                let reason = TurnEndReason::from_json(event.data.get("reason"));
                if let Some(notice) = turn_notice(event.seq, &reason) {
                    self.items.push(DurableItem::Chat(ChatItem::Notice(notice)));
                }
            }
            "llm/retry" => {
                let retry = as_int(event.data.get("retry")).unwrap_or(0);
                let max = as_int(event.data.get("maxRetries"));
                let failure = LlmFailure::from_json(event.data.get("failure"));
                let mut text = format!("Retrying model request ({retry}");
                if let Some(max) = max {
                    text.push_str(&format!("/{max}"));
                }
                text.push(')');
                if let Some(failure) = &failure {
                    text.push_str(&format!(": {}", failure.message));
                }
                self.items.push(DurableItem::Chat(ChatItem::Notice(NoticeChatItem {
                    seq: event.seq,
                    kind: "retry".into(),
                    text,
                    failure,
                })));
            }
            _ => {}
        }
    }

    fn build<'a>(&self, approvals: impl Iterator<Item = &'a ApprovalRequest>) -> Vec<ChatItem> {
        let mut pending_by_owner: HashMap<usize, &ApprovalRequest> = HashMap::new();
        for request in approvals {
            let Some(call_id) = &request.call_id else {
                continue;
            };
            if let Some(owner) = self.approval_owner(call_id) {
                pending_by_owner.insert(owner.id, request);
            }
        }
        self.items
            .iter()
            .filter_map(|item| match item {
                DurableItem::Chat(chat) => Some(chat.clone()),
                DurableItem::ToolPlaceholder(id) => {
                    let builder = self.tools.values().find(|b| b.id == *id)?;
                    Some(ChatItem::Tool(build_tool_item(builder, pending_by_owner.get(id).copied())))
                }
            })
            .collect()
    }
}

fn build_tool_item(builder: &ToolBuilder, pending: Option<&ApprovalRequest>) -> ToolChatItem {
    let result = builder.result.as_ref();
    let status = if let Some(result) = result {
        let denied = builder.approval_outcome.is_some_and(|o| o != ApprovalOutcome::AllowedOnce);
        if denied {
            ToolStatus::Denied
        } else if result.data.get("isError") == Some(&Value::Bool(true)) {
            ToolStatus::Failed
        } else {
            ToolStatus::Succeeded
        }
    } else if pending.is_some()
        || (builder.approval_asked && builder.approval_outcome.is_none() && !builder.turn_ended)
    {
        ToolStatus::AwaitingApproval
    } else if builder.turn_ended {
        ToolStatus::Cancelled
    } else {
        ToolStatus::Running
    };
    let item_seq = if builder.name == "mcp__phone__task" {
        builder.call_seq.unwrap_or(builder.seq)
    } else {
        builder.seq
    };
    ToolChatItem {
        call_id: builder.call_id.clone(),
        name: builder.name.clone(),
        arguments: builder.arguments.clone(),
        status,
        seq: Some(item_seq),
        call_seq: builder.call_seq,
        phone_run_id: builder.phone_run_id.clone(),
        result_parts: result
            .map(|r| {
                let message = Message::from_json(r.data.get("message"));
                message.parts
            })
            .unwrap_or_default(),
        failure: result.and_then(|r| LlmFailure::from_json(r.data.get("error"))),
        approval_outcome: builder.approval_outcome,
        pending_approval: pending.cloned(),
        meta: result.and_then(|r| r.data.get("meta").cloned()),
    }
}

fn turn_notice(seq: i64, reason: &TurnEndReason) -> Option<NoticeChatItem> {
    match reason.kind.as_str() {
        "completed" => None,
        "aborted" => Some(NoticeChatItem {
            seq,
            kind: "aborted".into(),
            text: "Stopped".into(),
            failure: None,
        }),
        "error" => Some(NoticeChatItem {
            seq,
            kind: "error".into(),
            text: reason
                .error
                .as_ref()
                .map(|e| e.message.clone())
                .unwrap_or_else(|| "The turn failed".into()),
            failure: reason.error.clone(),
        }),
        "max-tokens" => Some(NoticeChatItem {
            seq,
            kind: "max-tokens".into(),
            text: "Output token limit reached".into(),
            failure: None,
        }),
        "blocked" => Some(NoticeChatItem {
            seq,
            kind: "blocked".into(),
            text: "Turn blocked".into(),
            failure: None,
        }),
        "interrupted" => Some(NoticeChatItem {
            seq,
            kind: "interrupted".into(),
            text: "Turn interrupted".into(),
            failure: None,
        }),
        _ => None,
    }
}

impl Clone for ToolBuilder {
    fn clone(&self) -> Self {
        ToolBuilder {
            id: self.id,
            call_id: self.call_id.clone(),
            name: self.name.clone(),
            arguments: self.arguments.clone(),
            seq: self.seq,
            phone_run_id: self.phone_run_id.clone(),
            call_seq: self.call_seq,
            dispatched: self.dispatched,
            approval_asked: self.approval_asked,
            turn_ended: self.turn_ended,
            approval_outcome: self.approval_outcome,
            result: self.result.clone(),
        }
    }
}
