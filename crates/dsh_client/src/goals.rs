//! The session's long-term goal (`@deepseek-ai/dsh-goal`): the `goals/*`
//! Remote, the `goal` projection and the `goal/activation-changed` event.
//! Ported from `packages/dsh_client`'s `goals_api.dart`.
//!
//! * every verb is addressed by the owning session (`agentId`); mutations
//!   carry the exact current [`GoalRef`] (compare-and-set, a stale one fails
//!   with `GOAL_STALE_REVISION`);
//! * the durable state is the session's `goal` projection
//!   (`{goal, roundsStarted, createdAt, updatedAt}` or `null`), folded from
//!   `goal/change` session events; [`fold_goal_projection`] does the same over
//!   a follow window;
//! * whether an active goal continues by itself ([`GoalActivation`]) is
//!   process-local: `goals/get` reads it and `goal/activation-changed`
//!   announces each edge. Every session start disarms an active goal.

use crate::model::{SessionLogEvent, SessionProjections};
use crate::DshClient;
use dsh_core::error::{DshError, DshResult};
use dsh_core::json::{as_epoch_ms, as_int, as_list_or_empty, as_string};
use dsh_core::model::HostEvent;
use serde_json::{json, Map, Value};

/// Durable lifecycle phase of a goal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GoalPhase {
    Active,
    Paused,
    Blocked,
    Complete,
}

impl GoalPhase {
    pub fn from_wire(wire: &str) -> Option<Self> {
        match wire {
            "active" => Some(GoalPhase::Active),
            "paused" => Some(GoalPhase::Paused),
            "blocked" => Some(GoalPhase::Blocked),
            "complete" => Some(GoalPhase::Complete),
            _ => None,
        }
    }
}

/// Whether this Host process may continue an active goal automatically.
/// Never persisted: a reopened session's active goal starts `disarmed`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GoalActivation {
    Armed,
    Disarmed,
}

impl GoalActivation {
    pub fn from_wire(wire: &str) -> Option<Self> {
        match wire {
            "armed" => Some(GoalActivation::Armed),
            "disarmed" => Some(GoalActivation::Disarmed),
            _ => None,
        }
    }
}

/// Compare-and-set identity of one exact goal revision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoalRef {
    pub id: String,
    /// Positive; every durable mutation increments it.
    pub revision: i64,
}

impl GoalRef {
    pub fn from_json(json: Option<&Value>) -> Option<Self> {
        let map = json.and_then(|v| v.as_object())?;
        let id = as_string(map.get("id")).filter(|s| !s.is_empty())?;
        let revision = as_int(map.get("revision"))?;
        Some(GoalRef {
            id: id.to_string(),
            revision,
        })
    }

    /// Exactly `{id, revision}` (the strict codec rejects extra keys).
    pub fn to_json(&self) -> Map<String, Value> {
        let mut map = Map::new();
        map.insert("id".into(), Value::String(self.id.clone()));
        map.insert("revision".into(), Value::Number(self.revision.into()));
        map
    }
}

/// Why a goal is blocked (`phase: blocked` only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoalBlockReason {
    /// Lower-kebab-case classification chosen by the blocking policy.
    pub code: String,
    /// Explanation shown to people.
    pub message: String,
}

impl GoalBlockReason {
    pub fn from_json(json: Option<&Value>) -> Option<Self> {
        let map = json.and_then(|v| v.as_object())?;
        let message = as_string(map.get("message"))?;
        if message.trim().is_empty() {
            return None;
        }
        Some(GoalBlockReason {
            code: as_string(map.get("code")).unwrap_or("").to_string(),
            message: message.to_string(),
        })
    }
}

/// One durable goal revision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoalSnapshot {
    pub id: String,
    pub revision: i64,
    /// What the person asked to get done (may span lines).
    pub objective: String,
    pub phase: GoalPhase,
    pub blocked_reason: Option<GoalBlockReason>,
    /// Cap on automatic continuation rounds.
    pub max_goal_rounds: i64,
}

impl GoalSnapshot {
    pub fn from_json(json: Option<&Value>) -> Option<Self> {
        let map = json.and_then(|v| v.as_object())?;
        let ref_ = GoalRef::from_json(json)?;
        let objective = as_string(map.get("objective"))?;
        let phase = as_string(map.get("phase")).and_then(GoalPhase::from_wire)?;
        Some(GoalSnapshot {
            id: ref_.id,
            revision: ref_.revision,
            objective: objective.to_string(),
            phase,
            blocked_reason: (phase == GoalPhase::Blocked)
                .then(|| GoalBlockReason::from_json(map.get("blockedReason")))
                .flatten(),
            max_goal_rounds: as_int(map.get("maxGoalRounds")).unwrap_or(0),
        })
    }

    pub fn ref_(&self) -> GoalRef {
        GoalRef {
            id: self.id.clone(),
            revision: self.revision,
        }
    }
}

/// The `goal` projection value: the current goal with its counters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoalProjection {
    pub goal: GoalSnapshot,
    pub rounds_started: i64,
    pub created_at_ms: Option<i64>,
    pub updated_at_ms: Option<i64>,
}

impl GoalProjection {
    pub fn from_json(json: Option<&Value>) -> Option<Self> {
        let map = json.and_then(|v| v.as_object())?;
        let goal = GoalSnapshot::from_json(map.get("goal"))?;
        Some(GoalProjection {
            goal,
            rounds_started: as_int(map.get("roundsStarted")).unwrap_or(0),
            created_at_ms: as_epoch_ms(map.get("createdAt")),
            updated_at_ms: as_epoch_ms(map.get("updatedAt")),
        })
    }
}

/// `goals/get` view: the projection plus the process-local activation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoalView {
    pub projection: GoalProjection,
    /// `None` when a newer Host sends a value this client does not know.
    pub activation: Option<GoalActivation>,
}

impl GoalView {
    pub fn from_json(json: &Value) -> Option<Self> {
        let goal = GoalSnapshot::from_json(Some(json))?;
        Some(GoalView {
            projection: GoalProjection {
                goal,
                rounds_started: as_int(json.get("roundsStarted")).unwrap_or(0),
                created_at_ms: as_epoch_ms(json.get("createdAt")),
                updated_at_ms: as_epoch_ms(json.get("updatedAt")),
            },
            activation: as_string(json.get("activation")).and_then(GoalActivation::from_wire),
        })
    }

    pub fn goal(&self) -> &GoalSnapshot {
        &self.projection.goal
    }

    pub fn ref_(&self) -> GoalRef {
        self.projection.goal.ref_()
    }
}

/// One `goal/activation-changed` edge for `session_id`; `ref` and
/// `activation` are `None` when no goal is current any more.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoalActivationChange {
    pub session_id: String,
    pub ref_: Option<GoalRef>,
    pub activation: Option<GoalActivation>,
}

impl GoalActivationChange {
    /// `None` for any other Host event.
    pub fn from_host_event(event: &HostEvent) -> Option<Self> {
        let HostEvent::Unknown { event: name, raw, .. } = event else {
            return None;
        };
        if name != "goal/activation-changed" {
            return None;
        }
        let args = as_list_or_empty(raw.get("args"));
        let payload = args.first().and_then(|v| v.as_object());
        let session_id = as_string(payload.and_then(|p| p.get("sessionId")))?;
        let goal = payload.and_then(|p| p.get("goal")).and_then(|v| v.as_object());
        Some(GoalActivationChange {
            session_id: session_id.to_string(),
            ref_: goal.and_then(|g| GoalRef::from_json(Some(&Value::Object(g.clone())))),
            activation: goal
                .and_then(|g| g.get("activation").and_then(Value::as_str))
                .and_then(GoalActivation::from_wire),
        })
    }
}

/// The session's current goal over a follow window, the way the Host folds
/// its `goal` projection: start from the snapshot's `goal` value (as of
/// [`SessionProjections::as_of_seq`]), then apply the `goal/change` events
/// and goal rounds committed after it. When the snapshot carries no `goal`
/// key (an older Host) the whole loaded log is folded instead.
pub fn fold_goal_projection(
    projections: &SessionProjections,
    events: &[SessionLogEvent],
) -> Option<GoalProjection> {
    let seeded = projections.has("goal");
    let mut current = if seeded {
        GoalProjection::from_json(projections.values.get("goal"))
    } else {
        None
    };
    let after = if seeded {
        projections.as_of_seq
    } else {
        -1
    };
    for event in events {
        if event.seq <= after {
            continue;
        }
        match event.type_.as_str() {
            "goal/change" => {
                if event.data.get("operation").and_then(Value::as_str) == Some("clear") {
                    current = None;
                } else if let Some(goal) = GoalSnapshot::from_json(event.data.get("goal")) {
                    current = Some(GoalProjection {
                        goal,
                        rounds_started: as_int(event.data.get("roundsStarted")).unwrap_or(0),
                        created_at_ms: as_epoch_ms(event.data.get("createdAt")),
                        updated_at_ms: as_epoch_ms(event.data.get("updatedAt")),
                    });
                }
            }
            "user/message" => {
                let source = event.data.get("source").and_then(|v| v.as_object());
                let round = source.and_then(|s| as_int(s.get("round")));
                let is_goal_round = source.is_some_and(|s| {
                    s.get("kind").and_then(Value::as_str) == Some("goal")
                        && current.as_ref().is_some_and(|c| {
                            s.get("goalId").and_then(Value::as_str) == Some(c.goal.id.as_str())
                        })
                });
                if let Some(round) = round {
                    if is_goal_round && current.as_ref().is_some_and(|c| round > c.rounds_started) {
                        let prev = current.clone().unwrap();
                        current = Some(GoalProjection {
                            goal: prev.goal,
                            rounds_started: round,
                            created_at_ms: prev.created_at_ms,
                            updated_at_ms: prev.updated_at_ms,
                        });
                    }
                }
            }
            _ => {}
        }
    }
    current
}

impl DshClient {
    /// Whether this carrier can send `goals/get`. See `goal` for older Hosts.
    pub fn can_read_goal(&self) -> bool {
        self.supports_endpoint("goals/get")
    }

    /// Edit, pause, resume and clear all reach this Host.
    pub fn can_change_goal(&self) -> bool {
        ["goals/edit", "goals/pause", "goals/resume", "goals/clear"]
            .iter()
            .all(|endpoint| self.supports_endpoint(endpoint))
    }

    /// `None` when there is no goal or this Host only exposes the projection.
    pub async fn goal(&self, session_id: &str) -> DshResult<Option<GoalView>> {
        const ENDPOINT: &str = "goals/get";
        if !self.can_read_goal() {
            return Ok(None);
        }
        match self
            .rpc()
            .call(
                ENDPOINT,
                json!({"agentId": session_id}).as_object().unwrap().clone(),
                None,
            )
            .await
        {
            Ok(value) => Ok(value.as_ref().and_then(GoalView::from_json)),
            Err(error) => {
                if is_optional_endpoint_absent(&error, ENDPOINT) {
                    Ok(None)
                } else {
                    Err(error)
                }
            }
        }
    }

    /// `goals/create`: a new active goal. Fails with `GOAL_ALREADY_EXISTS`
    /// while an unfinished one is current.
    pub async fn create_goal(
        &self,
        session_id: &str,
        objective: &str,
        max_goal_rounds: Option<i64>,
    ) -> DshResult<GoalRef> {
        let mut request = Map::new();
        request.insert("objective".into(), Value::String(objective.trim().into()));
        if let Some(rounds) = max_goal_rounds {
            request.insert("maxGoalRounds".into(), Value::Number(rounds.into()));
        }
        let value = self
            .rpc()
            .call(
                "goals/create",
                json!({"agentId": session_id, "request": Value::Object(request)})
                    .as_object()
                    .unwrap()
                    .clone(),
                None,
            )
            .await?;
        goal_ref(value.as_ref(), "goals/create")
    }

    /// `goals/edit`: replaces the objective and/or the round cap; the phase
    /// stays.
    pub async fn edit_goal(
        &self,
        session_id: &str,
        ref_: &GoalRef,
        objective: Option<&str>,
        max_goal_rounds: Option<i64>,
    ) -> DshResult<GoalView> {
        if objective.is_none() && max_goal_rounds.is_none() {
            return Err(DshError::Protocol(
                "edit_goal needs an objective or a round cap".into(),
            ));
        }
        let mut request = Map::new();
        if let Some(objective) = objective {
            request.insert("objective".into(), Value::String(objective.trim().into()));
        }
        if let Some(rounds) = max_goal_rounds {
            request.insert("maxGoalRounds".into(), Value::Number(rounds.into()));
        }
        let value = self
            .rpc()
            .call(
                "goals/edit",
                json!({
                    "agentId": session_id,
                    "ref": Value::Object(ref_.to_json()),
                    "request": Value::Object(request),
                })
                .as_object()
                .unwrap()
                .clone(),
                None,
            )
            .await?;
        goal_view(value.as_ref(), "goals/edit")
    }

    /// `goals/pause`: an active goal stops continuing (phase `paused`).
    pub async fn pause_goal(&self, session_id: &str, ref_: &GoalRef) -> DshResult<GoalView> {
        let value = self
            .rpc()
            .call(
                "goals/pause",
                json!({"agentId": session_id, "ref": Value::Object(ref_.to_json())})
                    .as_object()
                    .unwrap()
                    .clone(),
                None,
            )
            .await?;
        goal_view(value.as_ref(), "goals/pause")
    }

    /// `goals/resume`: a paused or blocked goal, or an active one disarmed by
    /// a session start, continues again (while its round cap allows).
    pub async fn resume_goal(&self, session_id: &str, ref_: &GoalRef) -> DshResult<GoalView> {
        let value = self
            .rpc()
            .call(
                "goals/resume",
                json!({"agentId": session_id, "ref": Value::Object(ref_.to_json())})
                    .as_object()
                    .unwrap()
                    .clone(),
                None,
            )
            .await?;
        goal_view(value.as_ref(), "goals/resume")
    }

    /// `goals/complete`: marks the goal done.
    pub async fn complete_goal(&self, session_id: &str, ref_: &GoalRef) -> DshResult<GoalView> {
        let value = self
            .rpc()
            .call(
                "goals/complete",
                json!({"agentId": session_id, "ref": Value::Object(ref_.to_json())})
                    .as_object()
                    .unwrap()
                    .clone(),
                None,
            )
            .await?;
        goal_view(value.as_ref(), "goals/complete")
    }

    /// `goals/clear`: removes the current goal (its history stays in the
    /// log); returns the tombstone ref, one revision past `ref`.
    pub async fn clear_goal(&self, session_id: &str, ref_: &GoalRef) -> DshResult<GoalRef> {
        let value = self
            .rpc()
            .call(
                "goals/clear",
                json!({"agentId": session_id, "ref": Value::Object(ref_.to_json())})
                    .as_object()
                    .unwrap()
                    .clone(),
                None,
            )
            .await?;
        goal_ref(value.as_ref(), "goals/clear")
    }
}

fn goal_view(value: Option<&Value>, endpoint: &str) -> DshResult<GoalView> {
    value
        .and_then(GoalView::from_json)
        .ok_or_else(|| DshError::Protocol(format!("{endpoint} returned no goal")))
}

fn goal_ref(value: Option<&Value>, endpoint: &str) -> DshResult<GoalRef> {
    value
        .and_then(|v| GoalRef::from_json(v.get("ref")))
        .or_else(|| value.and_then(|v| GoalRef::from_json(Some(v))))
        .ok_or_else(|| DshError::Protocol(format!("{endpoint} returned no goal ref")))
}

fn is_optional_endpoint_absent(error: &DshError, endpoint: &str) -> bool {
    matches!(error, DshError::Remote(e)
        if e.code == "gateway/invocation-unavailable" || e.code == "METHOD_NOT_ALLOWED")
        && error
            .to_string()
            .contains(endpoint)
}
