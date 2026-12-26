//! Agent team board parsing.

use dsh_client::agent_team::*;
use dsh_client::model::*;
use serde_json::json;

#[test]
fn team_snapshot_parses() {
    let team = TeamSnapshot::from_json(Some(&json!({
        "enabled": true,
        "members": [{"id": "s1", "name": "lead", "role": "lead", "phase": "active"}],
        "tasks": [{"id": "t1", "subject": "do it", "status": "in_progress"}]
    })))
    .unwrap();
    assert_eq!(team.enabled, Some(true));
    assert!(team.members[0].lead);
    assert_eq!(team.tasks[0].status, "in_progress");
}

#[test]
fn team_task_deleted_is_dropped() {
    assert!(TeamTask::from_json(Some(&json!({"id": "t1", "status": "deleted"}))).is_none());
}

#[test]
fn board_from_baseline() {
    let mut projections = std::collections::HashMap::new();
    projections.insert(
        "root".to_string(),
        SessionProjections {
            as_of_seq: 42,
            values: json!({"agentTeam": {"enabled": true, "tasks": []}})
                .as_object()
                .unwrap()
                .clone(),
        },
    );
    let board = AgentTeamBoard::from_control(
        "root",
        &SessionControlUpdate::Baseline(projections),
    )
    .unwrap();
    assert!(board.is_baseline);
    assert_eq!(board.as_of_seq, 42);
    assert!(board.team.is_some());
}

#[test]
fn board_from_projection_only_for_root() {
    let update = SessionControlUpdate::Projection {
        session_id: "root".into(),
        key: "agentTeam".into(),
        value: json!({"enabled": false, "tasks": []}),
        seq: 7,
    };
    let board = AgentTeamBoard::from_control("root", &update).unwrap();
    assert!(!board.is_baseline);
    assert_eq!(board.as_of_seq, 7);
    let other = SessionControlUpdate::Projection {
        session_id: "child".into(),
        key: "agentTeam".into(),
        value: json!({"enabled": false, "tasks": []}),
        seq: 8,
    };
    assert!(AgentTeamBoard::from_control("root", &other).is_none());
}

#[test]
fn parse_control_frame_baseline_and_batch() {
    let baseline = parse_control_frame(&json!({
        "type": "baseline",
        "value": {"projections": {"root": {"asOfSeq": 3, "values": {}}}}
    }));
    assert!(matches!(&baseline[0], SessionControlUpdate::Baseline(_)));
    let batch = parse_control_frame(&json!({
        "sessionId": "root", "seq": 9,
        "changes": [{"key": "agentTeam", "val": {"enabled": true}}, {"key": "title", "val": "x"}]
    }));
    assert_eq!(batch.len(), 2);
    assert!(matches!(&batch[0], SessionControlUpdate::Projection { key, .. } if key == "agentTeam"));
}
