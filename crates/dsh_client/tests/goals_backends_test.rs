//! Goals and agent backends models + wire shapes.

use dsh_client::agent_backends::*;
use dsh_client::goals::*;
use dsh_client::model::*;
use serde_json::json;

#[test]
fn goal_snapshot_parses_blocked_reason() {
    let goal = GoalSnapshot::from_json(Some(&json!({
        "id": "g1", "revision": 3, "objective": "ship it", "phase": "blocked",
        "maxGoalRounds": 10,
        "blockedReason": {"code": "missing-credential", "message": "need API key"}
    })))
    .unwrap();
    assert_eq!(goal.phase, GoalPhase::Blocked);
    assert_eq!(goal.blocked_reason.as_ref().unwrap().code, "missing-credential");
    assert_eq!(goal.ref_().revision, 3);
}

#[test]
fn goal_view_parses_activation() {
    let view = GoalView::from_json(&json!({
        "id": "g1", "revision": 1, "objective": "x", "phase": "active",
        "roundsStarted": 2, "activation": "armed"
    }))
    .unwrap();
    assert_eq!(view.activation, Some(GoalActivation::Armed));
    assert_eq!(view.projection.rounds_started, 2);
}

#[test]
fn fold_goal_projection_applies_changes() {
    let mut projections = SessionProjections::empty();
    projections.values.insert(
        "goal".into(),
        json!({"goal": {"id": "g1", "revision": 1, "objective": "x", "phase": "active"}, "roundsStarted": 0}),
    );
    projections.as_of_seq = 1;
    let events = vec![
        SessionLogEvent::from_json(Some(&json!({
            "seq": 2, "time": 20, "type": "goal/change",
            "data": {"goal": {"id": "g1", "revision": 2, "objective": "y", "phase": "paused"}, "roundsStarted": 1}
        }))),
        SessionLogEvent::from_json(Some(&json!({
            "seq": 3, "time": 30, "type": "user/message",
            "data": {"source": {"kind": "goal", "goalId": "g1", "round": 2}}
        }))),
    ];
    let folded = fold_goal_projection(&projections, &events).unwrap();
    assert_eq!(folded.goal.objective, "y");
    assert_eq!(folded.goal.phase, GoalPhase::Paused);
    assert_eq!(folded.rounds_started, 2);
}

#[test]
fn agent_backend_info_effective_status() {
    let ready = AgentBackendInfo::from_json(&json!({
        "id": "claude", "label": "Claude Code", "kind": "native", "installed": true
    }))
    .unwrap();
    assert_eq!(ready.effective_status(), "ready");
    assert!(ready.is_ready());

    let needs = AgentBackendInfo::from_json(&json!({
        "id": "codex", "label": "Codex", "kind": "native", "installed": false,
        "install": {"version": "1.0.0"}, "executablePath": "/usr/bin/codex"
    }))
    .unwrap();
    assert_eq!(needs.effective_status(), "needs-component");
    assert!(needs.is_needs_component());
}

#[test]
fn agent_backends_snapshot_parses() {
    let snapshot = AgentBackendsSnapshot::from_json(&json!({
        "backends": [{"id": "claude", "label": "Claude", "kind": "native", "installed": true}],
        "live": [{"key": "k1"}]
    }))
    .unwrap();
    assert_eq!(snapshot.backends.len(), 1);
    assert_eq!(snapshot.backends[0].id, "claude");
    assert_eq!(snapshot.live.len(), 1);
}

#[test]
fn agent_session_summary_parses() {
    let summary = AgentSessionSummary::from_json(&json!({
        "id": "s1", "title": "Chat", "cwd": "/tmp", "updatedAt": 1700000000000_i64, "model": "claude-opus"
    }))
    .unwrap();
    assert_eq!(summary.title, "Chat");
    assert_eq!(summary.updated_at_ms, Some(1700000000000));
}
