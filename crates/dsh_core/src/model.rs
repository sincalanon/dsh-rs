//! Host event model for the `$events` stream, ported from `models.dart`.
//!
//! Parses one `$events` item: `ready`, `emit`, `waterfall` or `cancel`.
//! The client must never crash on a newer Host that adds fields or event
//! types, so unknown shapes become [`HostEvent::Unknown`] verbatim.

use crate::json::{as_epoch_ms, as_int, as_list_or_empty, as_map_or_empty, as_string};
use serde::Serialize;
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum HostEvent {
    /// Opening item of each `$events` generation.
    Ready { client_id: String, home: String },
    /// A session was created or adopted (possibly emitted twice).
    SessionAdded { summary: Value },
    SessionRemoved { session_id: String },
    /// A turn started (`running: true`) or the session went idle.
    SessionStatus { session_id: String, running: bool },
    SessionActivity { session_id: String, updated_at_ms: Option<i64> },
    /// A live failure with no turn position (show as a toast/banner).
    SessionError { session_id: String, message: String },
    CredentialUpdated { reference: String },
    SettingsUpdated { namespace: String, revision: Option<i64> },
    ApprovalRequested {
        event_id: String,
        agent_id: String,
        request: Value,
    },
    UserQuestionRequested {
        event_id: String,
        agent_id: String,
        request: Value,
    },
    // ApprovalRequested and UserQuestionRequested carry the raw waterfall
    // `request` payload; `dsh_client` parses it into ApprovalRequest /
    // UserQuestionRequest.
    /// A pending approval/question was answered (by any client) or withdrawn:
    /// dismiss its UI.
    RequestCancelled { event_id: String },
    /// Any other forwarded Host event (`llm/adapters-updated`,
    /// `commands/change`, `plugin-manager/*`, `schedule/changed`, ...),
    /// kept verbatim. `event_id` is set for unknown waterfalls: answer with
    /// `$events/result` (`pass`).
    Unknown {
        event: String,
        raw: Value,
        event_id: Option<String>,
        agent_id: Option<String>,
    },
}

impl HostEvent {
    pub fn from_frame(json: &Value) -> Self {
        let frame = as_map_or_empty(Some(json));
        match as_string(frame.get("type")) {
            Some("ready") => {
                let home = frame
                    .get("host")
                    .and_then(|h| h.get("home"))
                    .and_then(|v| match v {
                        Value::String(s) => Some(s.as_str()),
                        _ => None,
                    })
                    .unwrap_or("");
                HostEvent::Ready {
                    client_id: as_string(frame.get("clientId")).unwrap_or("").to_string(),
                    home: home.to_string(),
                }
            }
            Some("emit") => {
                let event = as_string(frame.get("event")).unwrap_or("").to_string();
                let args = as_list_or_empty(frame.get("args")).to_vec();
                Self::emit(event, args)
            }
            Some("waterfall") => {
                let event = as_string(frame.get("event")).unwrap_or("").to_string();
                let event_id = as_string(frame.get("eventId")).unwrap_or("").to_string();
                let agent_id = as_string(frame.get("agentId")).unwrap_or("").to_string();
                let request = frame.get("request").cloned().unwrap_or(Value::Null);
                match event.as_str() {
                    "approval/request" => HostEvent::ApprovalRequested {
                        event_id,
                        agent_id,
                        request,
                    },
                    "user-questions/request" => HostEvent::UserQuestionRequested {
                        event_id,
                        agent_id,
                        request,
                    },
                    _ => HostEvent::Unknown {
                        event,
                        raw: json.clone(),
                        event_id: Some(event_id),
                        agent_id: Some(agent_id),
                    },
                }
            }
            Some("cancel") => HostEvent::RequestCancelled {
                event_id: as_string(frame.get("eventId")).unwrap_or("").to_string(),
            },
            other => HostEvent::Unknown {
                event: other.unwrap_or("").to_string(),
                raw: json.clone(),
                event_id: None,
                agent_id: None,
            },
        }
    }

    fn emit(event: String, args: Vec<Value>) -> HostEvent {
        let arg = |i: usize| args.get(i);
        match event.as_str() {
            "api-session/added" => HostEvent::SessionAdded {
                summary: arg(0).cloned().unwrap_or(Value::Null),
            },
            "api-session/removed" => HostEvent::SessionRemoved {
                session_id: as_string(arg(0)).unwrap_or("").to_string(),
            },
            "api-session/status" => HostEvent::SessionStatus {
                session_id: as_string(arg(0)).unwrap_or("").to_string(),
                running: matches!(arg(1), Some(Value::Bool(true))),
            },
            "api-session/activity" => HostEvent::SessionActivity {
                session_id: as_string(arg(0)).unwrap_or("").to_string(),
                updated_at_ms: as_epoch_ms(arg(1)),
            },
            "api-session/error" => HostEvent::SessionError {
                session_id: as_string(arg(0)).unwrap_or("").to_string(),
                message: as_string(arg(1)).unwrap_or("").to_string(),
            },
            "credentials/reference-updated" => HostEvent::CredentialUpdated {
                reference: as_string(arg(0)).unwrap_or("").to_string(),
            },
            "settings/document-updated" => HostEvent::SettingsUpdated {
                namespace: as_string(arg(0)).unwrap_or("").to_string(),
                revision: as_int(arg(1)),
            },
            _ => HostEvent::Unknown {
                event,
                raw: serde_json::json!({"type": "emit", "args": args}),
                event_id: None,
                agent_id: None,
            },
        }
    }
}
