//! High-level chat API over [`DshRpc`] + [`DshMux`], ported from
//! `packages/dsh_client`'s `session_api.dart`.
//!
//! ```rust,ignore
//! let client = DshClient::connect("http://127.0.0.1:3080/?token=...").await?;
//! let created = client.create_session(None, None, None, None).await?;
//! let mut events = client.watch(&created.session_id, &WatchOptions::default());
//! client.prompt(&created.session_id, "hello", &[]).await?;
//! ```
//!
//! The same API runs over any [`Carrier`]: [`DshClient::new`] uses the local
//! HTTP/WebSocket carrier, [`DshClient::with_carrier`] accepts others (for
//! example the encrypted tunnel from `dsh_remote`).
//!
//! Not yet ported: subagent routing, file upload staging, attachment reads,
//! background list reads, activation, model/provider APIs, workspaces,
//! `session/control` watch, and the `ChatTranscript` reducer.

use crate::model::*;
use dsh_core::carrier::{Carrier, HttpCarrier, MuxOptions};
use dsh_core::connection::{DshConnection, DshLaunchUrl};
use dsh_core::error::{DshError, DshResult, RemoteError};
use dsh_core::json::{as_list_or_empty, as_map, as_map_or_empty, as_string, uuid_v4};
use dsh_core::mux::{ConnectionState, DshMux, MuxGeneration, MuxStream, StreamEvent};
use dsh_core::rpc::DshRpc;
use dsh_core::HostEvent;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{broadcast, mpsc};

/// Optional Host-side narrowing, never part of the Typert arguments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionArchiveFilter {
    Active,
    Archived,
}

impl SessionArchiveFilter {
    pub const CAPABILITY: &'static str = "remote.session.list.archive-filter.v1";
}

#[derive(Debug, Clone)]
pub struct WatchOptions {
    /// Request activation on a confirmed compatible Host.
    pub activate: bool,
    /// Receive live token deltas (assistant-stream frames).
    pub assistant_stream: bool,
    /// Initial window; the official web client uses 50 messages / 2 turns.
    pub turn_window: Option<TurnWindow>,
    /// Hard cap on the initial window.
    pub max_messages: Option<i64>,
    /// Forward this session's approvals, questions, status and errors.
    pub include_host_events: bool,
    pub include_connection_events: bool,
    /// Control surfaces need a fresh complete baseline after every follow
    /// discontinuity. Emit local `Sync` events and reopen on log gaps; the
    /// default read-only stream retains its snapshot-first contract.
    pub include_sync_events: bool,
    /// Reconcile requests not redelivered after a new Host ready generation.
    pub host_request_grace: Duration,
}

impl Default for WatchOptions {
    fn default() -> Self {
        WatchOptions {
            activate: false,
            assistant_stream: true,
            turn_window: Some(TurnWindow {
                min_messages: 50,
                min_turns: 2,
            }),
            max_messages: Some(500),
            include_host_events: true,
            include_connection_events: true,
            include_sync_events: false,
            host_request_grace: Duration::from_secs(3),
        }
    }
}

pub struct DshClient {
    carrier: Arc<dyn Carrier>,
    rpc: DshRpc,
    mux: Arc<DshMux>,
    http_carrier: Option<Arc<HttpCarrier>>,
}

impl DshClient {
    /// Local `dsh web` over HTTP + WebSocket ([`HttpCarrier`]).
    pub fn new(connection: Arc<DshConnection>, mux_options: MuxOptions) -> Self {
        let http_carrier = Arc::new(HttpCarrier::new(connection));
        let mux = DshMux::new(http_carrier.clone(), mux_options);
        let rpc = DshRpc::new(http_carrier.clone());
        DshClient {
            carrier: http_carrier.clone(),
            rpc,
            mux,
            http_carrier: Some(http_carrier),
        }
    }

    pub fn with_carrier(carrier: Arc<dyn Carrier>, mux_options: MuxOptions) -> Self {
        let mux = DshMux::new(carrier.clone(), mux_options);
        let rpc = DshRpc::new(carrier.clone());
        DshClient {
            carrier,
            rpc,
            mux,
            http_carrier: None,
        }
    }

    /// The HTTP carrier, when this client uses the local engine (or an SSH
    /// tunnel). `None` over the encrypted remote tunnel.
    pub fn http_carrier(&self) -> Option<&Arc<HttpCarrier>> {
        self.http_carrier.as_ref()
    }

    pub fn mux(&self) -> &Arc<DshMux> {
        &self.mux
    }

    pub fn rpc(&self) -> &DshRpc {
        &self.rpc
    }

    pub fn carrier(&self) -> &Arc<dyn Carrier> {
        &self.carrier
    }

    pub fn host_events(&self) -> broadcast::Receiver<HostEvent> {
        self.mux.host_events()
    }

    pub fn supports_endpoint(&self, endpoint: &str) -> bool {
        self.carrier.allows_endpoint(endpoint)
    }

    /// Local `dsh web` over HTTP + WebSocket. Exchanges the launch token
    /// for the session cookie first.
    pub async fn connect(launch_url: &str) -> DshResult<Self> {
        let parsed = DshLaunchUrl::try_parse(launch_url)
            .ok_or_else(|| DshError::Protocol(format!("no token in launch url: {launch_url}")))?;
        let connection = Arc::new(DshConnection::new(
            parsed.base_uri,
            None,
            None,
            Duration::from_secs(10),
            Duration::from_secs(120),
        )?);
        connection.login(&parsed.token).await?;
        Ok(DshClient::new(connection, MuxOptions::default()))
    }

    // -----------------------------------------------------------------------
    // Sessions

    /// `session/list`: every stored session, newest first, *including archived
    /// and subagent sessions*.
    pub async fn list_sessions(&self) -> DshResult<Vec<SessionSummary>> {
        let result = self
            .rpc
            .call("session/list", json!({"_request": {}}).as_object().unwrap().clone(), None)
            .await?;
        Ok(session_rows(result.as_ref()))
    }

    /// `session/create`. Pass `workspace_id` to attach the session to a
    /// workspace (its path becomes the cwd) or `cwd` for a bare directory;
    /// with neither, the Host uses the `dsh web` process cwd. `session_id`
    /// adopts or resumes an existing stored session instead
    /// (`session/writer-held` when another process holds it).
    pub async fn create_session(
        &self,
        cwd: Option<&str>,
        workspace_id: Option<&str>,
        agent_preset: Option<&str>,
        session_id: Option<&str>,
    ) -> DshResult<SessionCreated> {
        let mut request = serde_json::Map::new();
        if let Some(id) = workspace_id {
            request.insert("workspaceId".into(), Value::String(id.into()));
        }
        if let Some(cwd) = cwd {
            request.insert("cwd".into(), Value::String(cwd.into()));
        }
        if let Some(id) = session_id {
            request.insert("sessionId".into(), Value::String(id.into()));
        }
        if let Some(preset) = agent_preset {
            request.insert("agentPreset".into(), Value::String(preset.into()));
        }
        let value = self
            .rpc
            .call(
                "session/create",
                json!({"request": request}).as_object().unwrap().clone(),
                None,
            )
            .await?;
        let map = as_map_or_empty(value.as_ref());
        Ok(SessionCreated {
            session_id: as_string(map.get("sessionId")).unwrap_or("").to_string(),
            agent_preset: as_string(map.get("agentPreset")).map(str::to_string),
        })
    }

    /// `workspace/archiveSession`; returns the full archived set. Archiving a
    /// running session stops its work when `stop_activity` is true.
    pub async fn archive_session(&self, session_id: &str, stop_activity: Option<bool>) -> DshResult<Vec<String>> {
        let mut request = serde_json::Map::new();
        request.insert("sessionId".into(), Value::String(session_id.into()));
        if let Some(stop) = stop_activity {
            request.insert("stopActivity".into(), Value::Bool(stop));
        }
        let value = self
            .rpc
            .call(
                "workspace/archiveSession",
                json!({"request": request}).as_object().unwrap().clone(),
                None,
            )
            .await?;
        let map = as_map_or_empty(value.as_ref());
        Ok(dsh_core::json::as_string_list(map.get("archivedSessionIds")))
    }

    pub async fn unarchive_session(&self, session_id: &str) -> DshResult<Vec<String>> {
        let value = self
            .rpc
            .call(
                "workspace/unarchiveSession",
                json!({"request": {"sessionId": session_id}})
                    .as_object()
                    .unwrap()
                    .clone(),
                None,
            )
            .await?;
        let map = as_map_or_empty(value.as_ref());
        Ok(dsh_core::json::as_string_list(map.get("archivedSessionIds")))
    }

    /// `session/rename`; pins the title (automatic titling stops).
    pub async fn rename_session(&self, session_id: &str, title: &str) -> DshResult<String> {
        let value = self
            .rpc
            .call(
                "session/rename",
                json!({"request": {"sessionId": session_id, "title": title}})
                    .as_object()
                    .unwrap()
                    .clone(),
                None,
            )
            .await?;
        let map = as_map_or_empty(value.as_ref());
        Ok(as_string(map.get("title")).unwrap_or(title).to_string())
    }

    /// `session/fork`; omit `at_seq` to fork at the latest completed turn.
    pub async fn fork_session(&self, session_id: &str, at_seq: Option<i64>) -> DshResult<String> {
        let mut request = serde_json::Map::new();
        request.insert("sessionId".into(), Value::String(session_id.into()));
        if let Some(seq) = at_seq {
            request.insert("atSeq".into(), Value::Number(seq.into()));
        }
        let value = self
            .rpc
            .call(
                "session/fork",
                json!({"request": request}).as_object().unwrap().clone(),
                None,
            )
            .await?;
        let map = as_map_or_empty(value.as_ref());
        Ok(as_string(map.get("sessionId")).unwrap_or("").to_string())
    }

    /// `session/projections`: non-activating read; `None` for unknown sessions.
    pub async fn projections(&self, session_id: &str) -> DshResult<Option<SessionProjections>> {
        let value = self
            .rpc
            .call(
                "session/projections",
                json!({"request": {"sessionId": session_id}})
                    .as_object()
                    .unwrap()
                    .clone(),
                None,
            )
            .await?;
        Ok(value.as_ref().map(|v| SessionProjections::from_json(Some(v))))
    }

    /// `session/search`: the Host's ranked search over current user and
    /// assistant message text, one hit per session (best match first).
    /// At most 20 hits; `has_more` when the Host cut the list.
    pub async fn search_sessions_page(&self, query: &str) -> DshResult<SessionSearchPage> {
        let value = self
            .rpc
            .call(
                "session/search",
                json!({"request": {"query": query}}).as_object().unwrap().clone(),
                None,
            )
            .await?;
        let map = as_map_or_empty(value.as_ref());
        Ok(SessionSearchPage {
            items: as_list_or_empty(map.get("items"))
                .iter()
                .map(|i| {
                    let item = as_map_or_empty(Some(i));
                    SessionSearchHit {
                        session_id: as_string(item.get("sessionId")).unwrap_or("").to_string(),
                        snippet: as_string(item.get("snippet")).unwrap_or("").to_string(),
                    }
                })
                .collect(),
            has_more: map.get("hasMore") == Some(&Value::Bool(true)),
        })
    }

    // -----------------------------------------------------------------------
    // Prompting

    /// `session/prompt`; resolves once the prompt entered the Agent inbox and
    /// returns its `requestId` (echoed as `user/message.source.rpcId`).
    /// Retrying with the same `request_id` is idempotent. Content must contain
    /// non-whitespace text or an attachment (`gateway/bad-request` otherwise).
    #[allow(clippy::too_many_arguments)] // mirrors the Dart API surface
    pub async fn prompt(
        &self,
        session_id: &str,
        text: &str,
        images: &[PromptImage],
        file_receipt_ids: &[String],
        request_id: Option<&str>,
        mode: PromptMode,
        time_zone: Option<&str>,
    ) -> DshResult<String> {
        let id = request_id.map(str::to_string).unwrap_or_else(uuid_v4);
        let mut content: Vec<Value> = Vec::new();
        if !text.is_empty() {
            content.push(json!({"type": "text", "text": text}));
        }
        for image in images {
            content.push(Value::Object(image.to_json()));
        }
        for receipt in file_receipt_ids {
            content.push(json!({"type": "file", "receiptId": receipt}));
        }
        let mut request = serde_json::Map::new();
        request.insert("requestId".into(), Value::String(id.clone()));
        request.insert("sessionId".into(), Value::String(session_id.into()));
        request.insert("mode".into(), Value::String(mode.wire().into()));
        request.insert("content".into(), Value::Array(content));
        if let Some(tz) = time_zone {
            request.insert("clientTimeZone".into(), Value::String(tz.into()));
        }
        self.rpc
            .call(
                "session/prompt",
                json!({"request": request}).as_object().unwrap().clone(),
                None,
            )
            .await?;
        Ok(id)
    }

    /// `session/cancel`: interrupts the running turn; answers
    /// `{accepted: true}` even when idle.
    pub async fn cancel(&self, session_id: &str) -> DshResult<()> {
        self.rpc
            .call(
                "session/cancel",
                json!({"request": {"sessionId": session_id}})
                    .as_object()
                    .unwrap()
                    .clone(),
                None,
            )
            .await?;
        Ok(())
    }

    /// Edits/removes/steers a still-queued prompt (`session/updateQueue`).
    pub async fn update_queue(
        &self,
        session_id: &str,
        item_id: &str,
        edit_text: Option<&str>,
        remove: bool,
        steer: bool,
    ) -> DshResult<()> {
        let action = if remove {
            json!({"kind": "remove"})
        } else if steer {
            json!({"kind": "steer"})
        } else {
            json!({"kind": "edit", "content": [{"type": "text", "text": edit_text.unwrap_or("")}]})
        };
        self.rpc
            .call(
                "session/updateQueue",
                json!({"request": {"sessionId": session_id, "itemId": item_id, "action": action}})
                    .as_object()
                    .unwrap()
                    .clone(),
                None,
            )
            .await?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // History and live events

    /// `session/page`: events strictly before `before_seq` (when given), or the
    /// tail page ending exactly at `through_seq`.
    pub async fn history(
        &self,
        session_id: &str,
        through_seq: i64,
        before_seq: Option<i64>,
        max_messages: Option<i64>,
        turn_window: Option<&TurnWindow>,
    ) -> DshResult<HistoryPage> {
        let mut request = serde_json::Map::new();
        request.insert("address".into(), Value::String(session_address(session_id)));
        request.insert("throughSeq".into(), Value::Number(through_seq.into()));
        if let Some(before) = before_seq {
            request.insert("beforeSeq".into(), Value::Number(before.into()));
        }
        if let Some(max) = max_messages {
            request.insert("maxMessages".into(), Value::Number(max.into()));
        }
        if let Some(window) = turn_window {
            request.insert("turnWindow".into(), Value::Object(window.to_json()));
        }
        let value = self
            .rpc
            .call(
                "session/page",
                json!({"request": request}).as_object().unwrap().clone(),
                None,
            )
            .await?;
        let map = as_map_or_empty(value.as_ref());
        Ok(HistoryPage {
            events: as_list_or_empty(map.get("records"))
                .iter()
                .filter_map(|r| as_map(r).and_then(|m| m.get("event")))
                .map(|event| SessionLogEvent::from_json(Some(event)))
                .collect(),
            has_more: map.get("hasMore") == Some(&Value::Bool(true)),
        })
    }

    /// Live view of one session (snapshot first, then contiguous durable
    /// events, assistant-stream deltas and this session's host requests).
    /// The stream survives socket loss: it reopens `session/follow` on the
    /// next generation and emits a resync snapshot. Transient failures back
    /// off, six in a row without a snapshot end it; a 401/403 waits for the
    /// next login. It ends with an error for terminal Host failures
    /// (e.g. `session/not-found`).
    pub fn watch(self: &Arc<Self>, session_id: &str, options: WatchOptions) -> mpsc::UnboundedReceiver<DshEvent> {
        let (tx, rx) = mpsc::unbounded_channel();
        let watch = Arc::new(SessionWatch::new(
            self.clone(),
            session_id.to_string(),
            options,
            tx,
        ));
        tokio::spawn(async move {
            watch.run().await;
        });
        rx
    }

    // -----------------------------------------------------------------------
    // Approvals and questions

    /// Answers an `approval/request` (via `$events/result`).
    pub async fn respond_approval(
        &self,
        request: &ApprovalRequest,
        decision: ApprovalDecision,
    ) -> DshResult<()> {
        let outcome = match decision {
            ApprovalDecision::Pass => json!({"kind": "next"}),
            _ => json!({"kind": "result", "value": decision.wire()}),
        };
        self.respond_host_event(&request.event_id, outcome).await
    }

    /// Answers a `user-questions/request` while its tool call is still open.
    pub async fn answer_question(
        &self,
        request: &UserQuestionRequest,
        answers: &[QuestionAnswer],
    ) -> DshResult<()> {
        let outcome = json!({
            "kind": "result",
            "value": {"answers": answers.iter().map(|a| Value::Object(a.to_json())).collect::<Vec<_>>()}
        });
        self.respond_host_event(&request.event_id, outcome).await
    }

    /// Rejects a question request; use code `ASK_TIMED_OUT` with name
    /// `UserQuestionError` when a claimed timed wait expires locally.
    pub async fn reject_question(
        &self,
        request: &UserQuestionRequest,
        name: &str,
        message: &str,
        code: Option<&str>,
    ) -> DshResult<()> {
        let mut error = serde_json::Map::new();
        error.insert("name".into(), Value::String(name.into()));
        error.insert("message".into(), Value::String(message.into()));
        if let Some(code) = code {
            error.insert("code".into(), Value::String(code.into()));
        }
        self.respond_host_event(
            &request.event_id,
            json!({"kind": "rejected", "error": Value::Object(error)}),
        )
        .await
    }

    /// Claims a timed question wait (`userQuestions/attachWait`); items are
    /// `{remainingMs: n}`. Cancel the stream to release the claim.
    pub async fn claim_question_wait(
        &self,
        session_id: &str,
        call_id: &str,
    ) -> DshResult<Arc<MuxStream>> {
        self.mux
            .open(
                "userQuestions/attachWait",
                json!({"agentId": session_id, "callId": call_id})
                    .as_object()
                    .unwrap()
                    .clone(),
            )
            .await
    }

    /// Answers a `continued` question (from the `userQuestions` projection)
    /// after its tool call already returned; steers a reply into the agent.
    pub async fn answer_continued_question(
        &self,
        session_id: &str,
        call_id: &str,
        answers: &[QuestionAnswer],
    ) -> DshResult<bool> {
        let value = self
            .rpc
            .call(
                "userQuestions/answer",
                json!({"agentId": session_id, "callId": call_id,
                       "answer": {"answers": answers.iter().map(|a| Value::Object(a.to_json())).collect::<Vec<_>>()}})
                    .as_object()
                    .unwrap()
                    .clone(),
                None,
            )
            .await?;
        Ok(value == Some(Value::Bool(true)))
    }

    /// Low-level `$events/result`: `{kind: 'result', value}`, `{kind: 'next'}`
    /// or `{kind: 'rejected', error: {name, message, code?, details?}}`.
    ///
    /// Uses the *current* generation's `clientId` (pending requests are
    /// redelivered to new generations with the same `eventId`). The Host
    /// answers ok even when the request was already settled.
    pub async fn respond_host_event(&self, event_id: &str, outcome: Value) -> DshResult<()> {
        for attempt in 0..=2 {
            let generation = self.mux.ready(None).await?;
            match self
                .rpc
                .call(
                    "$events/result",
                    json!({
                        "clientId": generation.client_id,
                        "eventId": event_id,
                        "outcome": outcome,
                    })
                    .as_object()
                    .unwrap()
                    .clone(),
                    None,
                )
                .await
            {
                Ok(_) => {
                    self.mux.resolve_pending_request(event_id).await;
                    return Ok(());
                }
                Err(DshError::Remote(error))
                    if attempt < 2 && error.message.contains("identifies no active event stream") =>
                {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                }
                Err(other) => return Err(other),
            }
        }
        Err(DshError::Remote(RemoteError {
            code: "gateway/internal".into(),
            message: "respondHostEvent exhausted retries".into(),
            details: serde_json::Map::new(),
        }))
    }

    /// `commands/execute` (slash commands as typed in the composer).
    /// Compaction waits for model generation; its request owns the
    /// cancellation signal, so the ordinary HTTP deadline would cancel a
    /// healthy compaction.
    pub async fn execute_command(&self, session_id: &str, line: &str) -> DshResult<CommandResult> {
        let compact = line.trim().starts_with("/compact")
            && line
                .trim()
                .strip_prefix("/compact")
                .is_some_and(|rest| rest.is_empty() || rest.starts_with(char::is_whitespace));
        let timeout = compact.then_some(Duration::from_secs(30 * 60));
        let value = self
            .rpc
            .call(
                "commands/execute",
                json!({
                    "agentId": session_id,
                    "line": line,
                    "submittedAttachments": [],
                })
                .as_object()
                .unwrap()
                .clone(),
                timeout,
            )
            .await?;
        let map = as_map_or_empty(value.as_ref());
        let result = as_map_or_empty(map.get("result"));
        Ok(CommandResult {
            command_id: as_string(map.get("commandId")).map(str::to_string),
            success: result.get("kind") == Some(&Value::String("success".into())),
            text: as_string(result.get("text")).map(str::to_string),
        })
    }

    /// `directoryPicker/list`: one directory level (omit `path` for home).
    pub async fn list_directory(&self, path: Option<&str>) -> DshResult<DirectoryListing> {
        let mut args = serde_json::Map::new();
        if let Some(path) = path {
            args.insert("path".into(), Value::String(path.into()));
        }
        let value = self.rpc.call("directoryPicker/list", args, None).await?;
        let map = as_map_or_empty(value.as_ref());
        Ok(DirectoryListing {
            path: as_string(map.get("path")).unwrap_or("").to_string(),
            home: as_string(map.get("home")).unwrap_or("").to_string(),
            entries: as_list_or_empty(map.get("entries"))
                .iter()
                .map(|e| {
                    let entry = as_map_or_empty(Some(e));
                    DirectoryEntry {
                        name: as_string(entry.get("name")).unwrap_or("").to_string(),
                        path: as_string(entry.get("path")).unwrap_or("").to_string(),
                        hidden: entry.get("hidden") == Some(&Value::Bool(true)),
                    }
                })
                .collect(),
            truncated: map.get("truncated") == Some(&Value::Bool(true)),
        })
    }

    pub async fn close(&self) {
        self.mux.close().await;
        self.carrier.close().await;
    }
}

fn session_rows(result: Option<&Value>) -> Vec<SessionSummary> {
    let value = as_map_or_empty(result);
    as_list_or_empty(value.get("items"))
        .iter()
        .map(SessionSummary::from_json)
        .collect()
}

pub fn session_address(session_id: &str) -> String {
    // `sessionAddressOf` in agents_api.dart: bare ids are addressed as
    // `session:<id>`; already-addressed ids pass through.
    if session_id.contains(':') {
        session_id.to_string()
    } else {
        format!("session:{session_id}")
    }
}

// ---------------------------------------------------------------------------
// Session watch
// ---------------------------------------------------------------------------

/// Local ownership of one follow attempt, independent of the mux generation.
/// Retirement is immediate, even before queued stream events reach a consumer.
struct FollowEpoch {
    #[allow(dead_code)]
    generation: Option<MuxGeneration>,
    current: AtomicBool,
}

impl FollowEpoch {
    fn new(generation: Option<MuxGeneration>) -> Self {
        FollowEpoch {
            generation,
            current: AtomicBool::new(true),
        }
    }

    fn is_current(&self) -> bool {
        self.current.load(Ordering::SeqCst)
    }

    fn retire(&self) {
        self.current.store(false, Ordering::SeqCst);
    }
}

#[allow(dead_code)]
struct Resync(String);

struct SessionWatch {
    client: Arc<DshClient>,
    session_id: String,
    options: WatchOptions,
    tx: mpsc::UnboundedSender<DshEvent>,
    forwarded: Mutex<HashSet<String>>,
    stopped: AtomicBool,
    last_seq: Mutex<i64>,
    assistant_revision: Mutex<Option<i64>>,
    failures: Mutex<i32>,
    resyncs: Mutex<i32>,
    epoch: Mutex<Option<Arc<FollowEpoch>>>,
    epoch_generation: Mutex<Option<MuxGeneration>>,
    current: Mutex<Option<Arc<MuxStream>>>,
    next_epoch_id: Mutex<u64>,
}

impl SessionWatch {
    fn new(
        client: Arc<DshClient>,
        session_id: String,
        options: WatchOptions,
        tx: mpsc::UnboundedSender<DshEvent>,
    ) -> Self {
        SessionWatch {
            client,
            session_id,
            options,
            tx,
            forwarded: Mutex::new(HashSet::new()),
            stopped: AtomicBool::new(false),
            last_seq: Mutex::new(-1),
            assistant_revision: Mutex::new(None),
            failures: Mutex::new(0),
            resyncs: Mutex::new(0),
            epoch: Mutex::new(None),
            epoch_generation: Mutex::new(None),
            current: Mutex::new(None),
            next_epoch_id: Mutex::new(0),
        }
    }

    fn emit(&self, event: DshEvent) {
        if self.stopped.load(Ordering::SeqCst) {
            return;
        }
        if matches!(event, DshEvent::Sync { .. }) && !self.options.include_sync_events {
            return;
        }
        let _ = self.tx.send(event);
    }

    fn new_epoch(&self, generation: Option<MuxGeneration>) -> Arc<FollowEpoch> {
        let epoch = Arc::new(FollowEpoch::new(generation));
        *self.epoch.lock().unwrap() = Some(epoch.clone());
        epoch
    }

    fn current_epoch(&self) -> Option<Arc<FollowEpoch>> {
        self.epoch.lock().unwrap().clone()
    }

    fn follow_request(&self) -> serde_json::Map<String, Value> {
        let mut request = serde_json::Map::new();
        request.insert(
            "address".into(),
            Value::String(session_address(&self.session_id)),
        );
        if self.options.assistant_stream {
            request.insert("assistantStream".into(), Value::Bool(true));
        }
        if let Some(max) = self.options.max_messages {
            request.insert("maxMessages".into(), Value::Number(max.into()));
        }
        if let Some(window) = &self.options.turn_window {
            request.insert("turnWindow".into(), Value::Object(window.to_json()));
        }
        request
    }

    fn backoff_delay(&self, attempt: usize) -> Duration {
        let caps = &self.client.mux.options.retry_caps;
        let cap = caps[attempt.min(caps.len().saturating_sub(1))];
        cap.mul_f64(0.5 + rand_fraction() * 0.5)
    }

    async fn sleep(&self, delay: Duration) -> bool {
        tokio::time::sleep(delay).await;
        !self.stopped.load(Ordering::SeqCst)
    }

    async fn backoff(&self, attempt: usize) -> bool {
        self.sleep(self.backoff_delay(attempt)).await
    }

    async fn run(self: Arc<Self>) {
        if self.options.include_host_events {
            let this = self.clone();
            let mut host_events = self.client.mux.host_events();
            tokio::spawn(async move {
                while let Ok(event) = host_events.recv().await {
                    this.forward_host(event).await;
                }
            });
        }
        if self.options.include_connection_events {
            let this = self.clone();
            let mut states = self.client.mux.states();
            tokio::spawn(async move {
                while let Ok(state) = states.recv().await {
                    if state != ConnectionState::Connected {
                        if let Some(epoch) = this.current_epoch() {
                            epoch.retire();
                        }
                    }
                    this.emit(DshEvent::ConnectionState {
                        state,
                        error: this.client.mux.last_error().await,
                    });
                }
            });
        }
        self.loop_inner().await;
    }

    async fn loop_inner(self: &Arc<Self>) {
        while !self.stopped.load(Ordering::SeqCst) {
            if let Some(epoch) = self.current_epoch() {
                epoch.retire();
            }
            let epoch = self.new_epoch(None);
            self.emit(DshEvent::Sync {
                epoch: self.next_epoch_id(),
            });
            // Wait for ready.
            let generation = match self.client.mux.ready(None).await {
                Ok(g) => g,
                Err(error) => {
                    epoch.retire();
                    if self.recover(&error).await {
                        continue;
                    }
                    if !self.stopped.load(Ordering::SeqCst) {
                        let _ = self.tx.send(DshEvent::UnknownFrame(json!({"error": error.to_string()})));
                    }
                    break;
                }
            };
            if self.stopped.load(Ordering::SeqCst) {
                break;
            }
            *self.epoch_generation.lock().unwrap() = Some(generation.clone());
            epoch.retire();
            let epoch = self.new_epoch(Some(generation));
            self.emit(DshEvent::Sync {
                epoch: self.next_epoch_id(),
            });

            let stream = match self
                .client
                .mux
                .open(
                    "session/follow",
                    json!({"request": self.follow_request()})
                        .as_object()
                        .unwrap()
                        .clone(),
                )
                .await
            {
                Ok(s) => s,
                Err(error) => {
                    if self.recover(&error).await {
                        continue;
                    }
                    break;
                }
            };
            *self.current.lock().unwrap() = Some(stream.clone());
            let mut rx = stream.subscribe();
            let mut opened = false;
            loop {
                let Some(item) = rx.recv().await else {
                    break;
                };
                if self.stopped.load(Ordering::SeqCst) {
                    break;
                }
                match item {
                    StreamEvent::Item(value) => {
                        if !opened {
                            let first = parse_follow_frame(&self.session_id, &value, *self.last_seq.lock().unwrap() >= 0);
                            match first {
                                DshEvent::Snapshot(snapshot) => {
                                    if self.on_snapshot(*snapshot).await.is_err()
                                        && self.handle_resync(&epoch).await
                                    {
                                        break;
                                    }
                                    opened = true;
                                }
                                _ => {
                                    if self.handle_resync(&epoch).await {
                                        break;
                                    }
                                }
                            }
                        } else {
                            if let Err(Resync(_)) = self.on_frame(&value).await {
                                if self.handle_resync(&epoch).await {
                                    break;
                                }
                            }
                            *self.resyncs.lock().unwrap() = 0;
                        }
                    }
                    StreamEvent::End => break,
                    StreamEvent::Error(error) => {
                        if matches!(error, DshError::CarrierLost(_)) {
                            break;
                        }
                        if matches!(error, DshError::Closed(_)) {
                            return;
                        }
                        if self.recover(&error).await {
                            break;
                        }
                        return;
                    }
                }
            }
            if self.stopped.load(Ordering::SeqCst) {
                break;
            }
            // The Host ended the follow without an error: reopen shortly.
            epoch.retire();
            self.emit(DshEvent::Sync {
                epoch: self.next_epoch_id(),
            });
            if !self.sleep(Duration::from_millis(500)).await {
                break;
            }
        }
    }

    fn next_epoch_id(&self) -> u64 {
        let mut id = self.next_epoch_id.lock().unwrap();
        *id += 1;
        *id
    }

    async fn handle_resync(self: &Arc<Self>, epoch: &Arc<FollowEpoch>) -> bool {
        // Returns true when the caller should break out of the item loop.
        if !epoch.is_current() {
            return true;
        }
        epoch.retire();
        self.emit(DshEvent::Sync {
            epoch: self.next_epoch_id(),
        });
        let stream = self.current.lock().unwrap().take();
        if let Some(stream) = stream {
            stream.cancel().await;
        }
        if self.stopped.load(Ordering::SeqCst) {
            return true;
        }
        let count = {
            let mut resyncs = self.resyncs.lock().unwrap();
            *resyncs += 1;
            if *resyncs >= 6 {
                return true;
            }
            *resyncs
        };
        count > 1 && !self.backoff(count.saturating_sub(2) as usize).await
    }

    async fn recover(&self, error: &DshError) -> bool {
        if self.stopped.load(Ordering::SeqCst) {
            return false;
        }
        if matches!(error, DshError::CarrierRefused { .. })
            || matches!(error, DshError::Http { status_code: 401 | 403, .. })
        {
            // Wait for the next login: a new ready generation.
            let mut generations = self.client.mux.generations();
            if generations.recv().await.is_ok() {
                return !self.stopped.load(Ordering::SeqCst);
            }
            return false;
        }
        let transient = matches!(error, DshError::Transport { .. })
            || matches!(error, DshError::Protocol(_))
            || matches!(
                error,
                DshError::Http {
                    status_code: 408 | 429 | 500..,
                    ..
                }
            )
            || matches!(error, DshError::Remote(r) if r.code == "gateway/internal"
                || r.details.get("retryable") == Some(&Value::Bool(true)));
        let attempt = {
            let mut failures = self.failures.lock().unwrap();
            *failures += 1;
            if !transient || *failures >= 6 {
                return false;
            }
            (*failures - 1) as usize
        };
        self.backoff(attempt).await
    }

    async fn forward_host(self: &Arc<Self>, event: HostEvent) {
        match &event {
            HostEvent::Ready { .. } => {
                // Requests settled elsewhere while disconnected are not
                // redelivered: reconcile after the grace period.
                let forwarded: Vec<String> = self.forwarded.lock().unwrap().iter().cloned().collect();
                let client = self.client.clone();
                let this = self.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(this.options.host_request_grace).await;
                    let pending: HashSet<String> = client
                        .mux
                        .pending_requests()
                        .await
                        .iter()
                        .filter_map(|e| match e {
                            HostEvent::ApprovalRequested { event_id, .. }
                            | HostEvent::UserQuestionRequested { event_id, .. } => Some(event_id.clone()),
                            HostEvent::Unknown {
                                event_id: Some(id),
                                ..
                            } => Some(id.clone()),
                            _ => None,
                        })
                        .collect();
                    for id in forwarded {
                        if !pending.contains(&id) && this.forwarded.lock().unwrap().remove(&id) {
                            this.emit(DshEvent::Host(HostEvent::RequestCancelled {
                                event_id: id,
                            }));
                        }
                    }
                });
            }
            HostEvent::ApprovalRequested { event_id, .. } => {
                self.forwarded.lock().unwrap().insert(event_id.clone());
                self.emit(DshEvent::Host(event));
            }
            HostEvent::UserQuestionRequested { event_id, .. } => {
                self.forwarded.lock().unwrap().insert(event_id.clone());
                self.emit(DshEvent::Host(event));
            }
            HostEvent::Unknown {
                event_id: Some(id),
                ..
            } => {
                self.forwarded.lock().unwrap().insert(id.clone());
                self.emit(DshEvent::Host(event));
            }
            HostEvent::RequestCancelled { event_id } => {
                if self.forwarded.lock().unwrap().remove(event_id) {
                    self.emit(DshEvent::Host(event));
                }
            }
            HostEvent::SessionStatus { .. }
            | HostEvent::SessionError { .. }
            | HostEvent::SessionRemoved { .. } => {
                self.emit(DshEvent::Host(event));
            }
            _ => {}
        }
    }

    async fn on_snapshot(self: &Arc<Self>, snapshot: SessionSnapshot) -> Result<(), Resync> {
        *self.assistant_revision.lock().unwrap() = snapshot.assistant_revision;
        let mut events = snapshot.events.clone();
        let last_seq = *self.last_seq.lock().unwrap();
        if last_seq >= 0 && snapshot.cursor > last_seq {
            let first_seq = events.first().map(|e| e.seq).unwrap_or(snapshot.cursor + 1);
            if first_seq > last_seq + 1 {
                let filled = self
                    .fill(last_seq + 1, first_seq, snapshot.cursor)
                    .await
                    .map_err(|e| Resync(e.to_string()))?;
                if self.options.include_sync_events {
                    let mut expected = last_seq + 1;
                    for event in &filled {
                        if event.seq != expected {
                            return Err(Resync("incomplete snapshot history repair".into()));
                        }
                        expected += 1;
                    }
                    if expected != first_seq {
                        return Err(Resync("incomplete snapshot history repair".into()));
                    }
                }
                events = [filled, events].concat();
            }
        }
        if self.stopped.load(Ordering::SeqCst) {
            return Err(Resync("stopped".into()));
        }
        *self.last_seq.lock().unwrap() = snapshot.cursor;
        *self.failures.lock().unwrap() = 0;
        self.emit(DshEvent::Snapshot(Box::new(SessionSnapshot {
            events,
            ..snapshot
        })));
        Ok(())
    }

    async fn on_frame(self: &Arc<Self>, value: &Value) -> Result<(), Resync> {
        let event = parse_follow_frame(&self.session_id, value, false);
        match event {
            DshEvent::Log(log) => {
                let last_seq = *self.last_seq.lock().unwrap();
                if log.seq <= last_seq {
                    return Ok(());
                }
                if log.seq > last_seq + 1 {
                    if self.options.include_sync_events {
                        return Err(Resync(format!("resync after gap before seq {}", log.seq)));
                    }
                    let filled = self
                        .fill(last_seq + 1, log.seq, log.seq - 1)
                        .await
                        .map_err(|e| Resync(e.to_string()))?;
                    if filled.is_empty()
                        || filled.first().map(|e| e.seq) != Some(last_seq + 1)
                        || filled.last().map(|e| e.seq) != Some(log.seq - 1)
                    {
                        return Err(Resync(format!("unrepairable gap before seq {}", log.seq)));
                    }
                    for event in filled {
                        self.emit(DshEvent::Log(event));
                    }
                }
                *self.last_seq.lock().unwrap() = log.seq;
                self.emit(DshEvent::Log(log));
                Ok(())
            }
            DshEvent::AssistantStream(frame) => {
                let expected = self
                    .assistant_revision
                    .lock()
                    .unwrap()
                    .map(|r| r + 1)
                    .unwrap_or(1);
                if frame.revision() != expected {
                    return Err(Resync(format!(
                        "assistant stream skipped revision {expected}"
                    )));
                }
                *self.assistant_revision.lock().unwrap() = Some(frame.revision());
                self.emit(DshEvent::AssistantStream(frame));
                Ok(())
            }
            DshEvent::Snapshot(_) => Err(Resync("unexpected second snapshot".into())),
            other => {
                self.emit(other);
                Ok(())
            }
        }
    }

    async fn fill(&self, from: i64, before: i64, through: i64) -> DshResult<Vec<SessionLogEvent>> {
        let mut out: Vec<SessionLogEvent> = Vec::new();
        let mut before_seq = before;
        while before_seq > from {
            let page = self
                .client
                .history(
                    &self.session_id,
                    through,
                    Some(before_seq),
                    Some(500),
                    None,
                )
                .await?;
            let usable: Vec<SessionLogEvent> = page
                .events
                .into_iter()
                .filter(|e| e.seq >= from && e.seq < before_seq)
                .collect();
            if usable.is_empty() {
                break;
            }
            let first_seq = usable.first().unwrap().seq;
            out.extend(usable.into_iter().rev());
            before_seq = first_seq;
            if !page.has_more {
                break;
            }
        }
        out.reverse();
        Ok(out)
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
