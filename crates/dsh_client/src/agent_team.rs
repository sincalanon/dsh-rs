//! The task board is owned by a subagent tree's root Session. It is a
//! projection, not an `agentTeams/listTasks` Remote method.
//! Ported from `packages/dsh_client`'s `agent_team_api.dart`.
//!
//! `watch_agent_team` reads `session/control` frames (baseline first, then
//! per-key projections) and keeps only this root's `agentTeam` cuts.

use crate::model::{SessionControlUpdate, SessionProjections};
use crate::DshClient;
use dsh_core::error::{DshError, DshResult};
use dsh_core::json::{as_int, as_list_or_empty, as_string, as_string_list};
use dsh_core::mux::{MuxStream, StreamEvent};
use serde_json::Value;
use std::collections::HashMap;

/// One shared task (`TeamTaskView`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TeamTask {
    pub id: String,
    pub revision: i64,
    pub subject: String,
    pub description: String,
    pub status: String,
    pub owner_id: Option<String>,
    pub owner_name: Option<String>,
    pub ready: bool,
    pub blocked_by: Vec<String>,
    pub write_scopes: Vec<String>,
    pub warnings: Vec<String>,
}

impl TeamTask {
    pub fn from_json(json: Option<&Value>) -> Option<Self> {
        let map = json.and_then(|v| v.as_object())?;
        let id = as_string(map.get("id")).filter(|s| !s.is_empty())?;
        let status = as_string(map.get("status")).unwrap_or("pending");
        if status == "deleted" {
            return None;
        }
        Some(TeamTask {
            id: id.to_string(),
            revision: as_int(map.get("revision")).unwrap_or(0),
            subject: as_string(map.get("subject")).unwrap_or(id).to_string(),
            description: as_string(map.get("description")).unwrap_or("").to_string(),
            status: status.to_string(),
            owner_id: as_string(map.get("ownerId")).map(str::to_string),
            owner_name: as_string(map.get("ownerName")).map(str::to_string),
            ready: map.get("ready") == Some(&Value::Bool(true)),
            blocked_by: as_string_list(map.get("blockedBy")),
            write_scopes: as_string_list(map.get("writeScopes")),
            warnings: as_string_list(map.get("warnings")),
        })
    }
}

/// One team member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TeamMember {
    /// The member's Session id (the Lead's is the Team id).
    pub id: String,
    /// Permanent lower-case name (`reviewer`); the Lead's is `lead`.
    pub name: String,
    pub lead: bool,
    /// Durable lifecycle: `provisioning`, `active` or `failed`. Turn
    /// activity comes from the member Session's status.
    pub phase: String,
    pub error: Option<String>,
}

impl TeamMember {
    pub fn from_json(json: Option<&Value>) -> Option<Self> {
        let map = json.and_then(|v| v.as_object())?;
        let id = as_string(map.get("id")).filter(|s| !s.is_empty())?;
        Some(TeamMember {
            id: id.to_string(),
            name: as_string(map.get("name")).unwrap_or(id).to_string(),
            lead: map.get("role").and_then(Value::as_str) == Some("lead"),
            phase: as_string(map.get("phase")).unwrap_or("active").to_string(),
            error: as_string(map.get("error")).map(str::to_string),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TeamSnapshot {
    /// Saved Team mode in 0.3; `None` when a historical projection omits it.
    pub enabled: Option<bool>,
    /// Historical roster. In 0.3 the roster lives in `subagentCatalog`.
    pub members: Vec<TeamMember>,
    pub tasks: Vec<TeamTask>,
    /// The first rejected persisted Team record; members and tasks then
    /// stay at the last valid state.
    pub failure: Option<String>,
}

impl TeamSnapshot {
    pub fn from_json(json: Option<&Value>) -> Option<Self> {
        let map = json.and_then(|v| v.as_object())?;
        Some(TeamSnapshot {
            enabled: map.get("enabled").and_then(Value::as_bool),
            members: as_list_or_empty(map.get("members"))
                .iter()
                .filter_map(|m| TeamMember::from_json(Some(m)))
                .collect(),
            tasks: as_list_or_empty(map.get("tasks"))
                .iter()
                .filter_map(|t| TeamTask::from_json(Some(t)))
                .collect(),
            failure: as_string(map.get("failure")).map(str::to_string),
        })
    }

    pub fn empty() -> Self {
        TeamSnapshot::default()
    }
}

/// A read or one `session/control` cut of the root's shared task board.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentTeamBoard {
    pub root_session_id: String,
    pub as_of_seq: i64,
    /// `None` clears a previous board (projection absent or removed).
    pub team: Option<TeamSnapshot>,
    /// A complete new control baseline replaces the previous generation,
    /// even when its sequence is lower than the previous Host's value.
    pub is_baseline: bool,
}

impl AgentTeamBoard {
    /// Reuse an App's existing shared control stream without opening another.
    pub fn from_control(root_session_id: &str, update: &SessionControlUpdate) -> Option<Self> {
        match update {
            SessionControlUpdate::Baseline(projections) => Some(AgentTeamBoard {
                root_session_id: root_session_id.to_string(),
                as_of_seq: projections.get(root_session_id).map(|p| p.as_of_seq).unwrap_or(-1),
                team: projections.get(root_session_id).and_then(|p| p.agent_team()),
                is_baseline: true,
            }),
            SessionControlUpdate::Projection {
                session_id,
                key,
                value,
                seq,
            } if session_id == root_session_id && key == "agentTeam" => Some(AgentTeamBoard {
                root_session_id: root_session_id.to_string(),
                as_of_seq: *seq,
                team: TeamSnapshot::from_json(Some(value)),
                is_baseline: false,
            }),
            _ => None,
        }
    }
}

impl DshClient {
    /// Changes the supplied root's Team mode; the Host validates ownership.
    /// Keeps void success and refusal details as [`DshError`]. `None` means
    /// the endpoint is absent or refused by the remote tunnel allow-list.
    pub async fn set_agent_team_enabled(
        &self,
        root_session_id: &str,
        enabled: bool,
    ) -> DshResult<Option<()>> {
        const ENDPOINT: &str = "agentTeams/setEnabled";
        match self
            .rpc()
            .call(
                ENDPOINT,
                serde_json::json!({"agentId": root_session_id, "enabled": enabled})
                    .as_object()
                    .unwrap()
                    .clone(),
                None,
            )
            .await
        {
            Ok(_) => Ok(Some(())),
            Err(error) => {
                if is_optional_endpoint_absent(&error, ENDPOINT) {
                    Ok(None)
                } else {
                    Err(error)
                }
            }
        }
    }

    /// Passive read. The caller supplies the tree root, not an arbitrary
    /// child. `None` means the Session or its Team projection is absent.
    pub async fn read_agent_team(&self, root_session_id: &str) -> DshResult<Option<AgentTeamBoard>> {
        if !self.supports_endpoint("session/projections") {
            return Ok(None);
        }
        let Some(value) = self.projections(root_session_id).await? else {
            return Ok(None);
        };
        let Some(team) = value.agent_team() else {
            return Ok(None);
        };
        Ok(Some(AgentTeamBoard {
            root_session_id: root_session_id.to_string(),
            as_of_seq: value.as_of_seq,
            team: Some(team),
            is_baseline: true,
        }))
    }

    /// Receives complete baselines and this root's board replacements. The
    /// underlying control stream handles reconnect and cancellation.
    /// Returns the raw `session/control` stream; callers filter with
    /// [`AgentTeamBoard::from_control`].
    pub async fn watch_session_control(&self) -> DshResult<std::sync::Arc<MuxStream>> {
        self.mux().open("session/control", Default::default()).await
    }

}

/// Parse one `session/control` frame into control updates (baseline first,
/// then per-key projections; 0.2.2 batches all keys changed by one
/// committed event).
pub fn parse_control_frame(value: &Value) -> Vec<SessionControlUpdate> {
    let Some(map) = value.as_object() else {
        return Vec::new();
    };
    if map.get("type").and_then(Value::as_str) == Some("baseline") {
        let projections = map
            .get("value")
            .and_then(|v| v.as_object())
            .and_then(|m| m.get("projections"))
            .and_then(|v| v.as_object());
        let projections: HashMap<String, SessionProjections> = projections
            .map(|m| {
                m.iter()
                    .map(|(id, v)| (id.clone(), SessionProjections::from_json(Some(v))))
                    .collect()
            })
            .unwrap_or_default();
        return vec![SessionControlUpdate::Baseline(projections)];
    }
    let session_id = as_string(map.get("sessionId")).unwrap_or("").to_string();
    let seq = as_int(map.get("seq")).unwrap_or(-1);
    if let Some(changes) = map.get("changes").and_then(|v| v.as_array()) {
        return changes
            .iter()
            .filter_map(|change| {
                let entry = change.as_object()?;
                Some(SessionControlUpdate::Projection {
                    session_id: session_id.clone(),
                    key: as_string(entry.get("key")).unwrap_or("").to_string(),
                    value: entry.get("val").cloned().unwrap_or(Value::Null),
                    seq,
                })
            })
            .collect();
    }
    vec![SessionControlUpdate::Projection {
        session_id,
        key: as_string(map.get("key")).unwrap_or("").to_string(),
        value: map.get("value").cloned().unwrap_or(Value::Null),
        seq,
    }]
}

fn is_optional_endpoint_absent(error: &DshError, endpoint: &str) -> bool {
    matches!(error, DshError::Remote(e)
        if e.code == "gateway/invocation-unavailable" || e.code == "METHOD_NOT_ALLOWED")
        && error.to_string().contains(endpoint)
}
