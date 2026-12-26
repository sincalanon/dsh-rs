//! Companion vitals, snapshot, migration validation and prompt capability.

use dsh_client::companion::*;
use serde_json::json;

#[test]
fn vitals_clamps_and_defaults() {
    let vitals = CompanionVitals::from_json(Some(&json!({
        "valence": 1.5, "energy": -0.2, "activity": "snack",
        "activityUntil": 1700000001000_i64, "thought": "hi"
    })));
    assert_eq!(vitals.valence, 1.0);
    assert_eq!(vitals.energy, 0.0);
    assert_eq!(vitals.closeness, 0.0);
    assert_eq!(vitals.activity, "snack");
}

#[test]
fn snapshot_activity_left() {
    let snapshot = CompanionSnapshot::from_json(Some(&json!({
        "storeId": "s1", "revision": 3, "memoryRevision": 1,
        "asOf": 1700000000000_i64,
        "state": {"activity": "play", "activityUntil": 1700000005000_i64},
        "capabilities": {"memories": true}
    })))
    .unwrap();
    assert_eq!(snapshot.activity_left_ms(), 5000);
    assert!(snapshot.memories);
}

#[test]
fn migration_snapshot_strict_validation() {
    let good = CompanionMigrationSnapshot::from_json(Some(&json!({
        "v": 1,
        "storeId": "123e4567-e89b-12d3-a456-426614174000",
        "revision": 2, "memoryRevision": 1,
        "memories": [{
            "id": "123e4567-e89b-12d3-a456-426614174001",
            "kind": "fact", "text": "likes tea", "keywords": ["tea"],
            "pinned": false, "source": {"kind": "manual"},
            "expiresAt": null, "createdAt": 1700000000000_i64, "updatedAt": 1700000000000_i64
        }]
    })))
    .unwrap();
    assert_eq!(good.memories.len(), 1);
    // Bad UUID rejected.
    assert!(CompanionMigrationSnapshot::from_json(Some(&json!({
        "v": 1, "storeId": "not-a-uuid", "revision": 1, "memoryRevision": 0, "memories": []
    })))
    .is_err());
    // memoryRevision > revision rejected.
    assert!(CompanionMigrationSnapshot::from_json(Some(&json!({
        "v": 1, "storeId": "123e4567-e89b-12d3-a456-426614174000",
        "revision": 1, "memoryRevision": 2, "memories": []
    })))
    .is_err());
}

#[test]
fn migration_after_deletion_advances() {
    let read = CompanionMigrationSnapshot::from_json(Some(&json!({
        "v": 1,
        "storeId": "123e4567-e89b-12d3-a456-426614174000",
        "revision": 2, "memoryRevision": 1,
        "memories": [{
            "id": "123e4567-e89b-12d3-a456-426614174001",
            "kind": "fact", "text": "likes tea", "keywords": [],
            "pinned": false, "source": {"kind": "manual"},
            "expiresAt": null, "createdAt": 1700000000000_i64, "updatedAt": 1700000000000_i64
        }]
    })))
    .unwrap();
    let next = read
        .after_deletion(
            "123e4567-e89b-12d3-a456-426614174001",
            Some(&json!({
                "v": 1, "storeId": "123e4567-e89b-12d3-a456-426614174000",
                "deleted": true, "revision": 3, "memoryRevision": 2
            })),
        )
        .unwrap();
    assert_eq!(next.revision, 3);
    assert!(next.memories.is_empty());
    // Unconfirmed revision jump rejected.
    assert!(read
        .after_deletion(
            "x",
            Some(&json!({
                "v": 1, "storeId": "123e4567-e89b-12d3-a456-426614174000",
                "deleted": true, "revision": 99, "memoryRevision": 2
            })),
        )
        .is_err());
}

#[test]
fn prompt_capability_validates_modes() {
    let capability = CompanionPromptCapability::from_json(Some(&json!({
        "v": 1, "supported": true, "instanceId": "i1", "sessionId": "s1",
        "profileRevision": 4, "memoryMode": "automatic", "hive": true
    })))
    .unwrap();
    assert_eq!(capability.memory_mode, "automatic");
    assert!(capability.hive);
    assert_eq!(capability.phone_memory_version, 0);
    // phone mode requires phoneMemory.
    assert!(CompanionPromptCapability::from_json(Some(&json!({
        "v": 1, "supported": true, "instanceId": "i1", "sessionId": "s1",
        "profileRevision": 4, "memoryMode": "phone"
    })))
    .is_none());
}

#[test]
fn memory_write_roundtrip() {
    let memory = CompanionMemory {
        id: "123e4567-e89b-12d3-a456-426614174001".into(),
        text: "likes tea".into(),
        kind: "fact".into(),
        keywords: vec!["tea".into()],
        pinned: false,
        source: CompanionMemorySource {
            kind: "manual".into(),
            session_id: None,
            message_id: None,
        },
        expires_at_ms: None,
        created_at_ms: None,
        updated_at_ms: None,
    };
    assert!(memory.validate_write().is_ok());
    let written = memory.to_write();
    assert_eq!(written["id"], json!("123e4567-e89b-12d3-a456-426614174001"));
    assert_eq!(written["expiresAt"], json!(null));
}

#[test]
fn prompt_scope_currentness() {
    let gen = dsh_core::mux::MuxGeneration {
        number: 2,
        client_id: "c1".into(),
        home: "h".into(),
    };
    let scope = CompanionPromptScope {
        generation: gen.clone(),
        follow_epoch: 5,
        session_scope: "watch-1".into(),
        instance_id: "i1".into(),
        session_id: "s1".into(),
    };
    assert!(scope.is_current(&gen, 5));
    assert!(!scope.is_current(&gen, 6));
    let older = dsh_core::mux::MuxGeneration {
        number: 1,
        client_id: "c1".into(),
        home: "h".into(),
    };
    assert!(!scope.is_current(&older, 5));
}

#[test]
fn prompt_commit_identity_validation() {
    let gen = dsh_core::mux::MuxGeneration {
        number: 1,
        client_id: "c".into(),
        home: "h".into(),
    };
    let scope = CompanionPromptScope {
        generation: gen,
        follow_epoch: 1,
        session_scope: "w".into(),
        instance_id: "i1".into(),
        session_id: "s1".into(),
    };
    assert!(CompanionPromptCommit::new(scope.clone(), "req-1", vec!["e1".into()]).is_some());
    assert!(CompanionPromptCommit::new(scope.clone(), "", vec![]).is_none());
    assert!(CompanionPromptCommit::new(scope, "req-1", vec!["e1".into(), "e1".into()]).is_none());
}

#[test]
fn prompt_commit_matches_user_message() {
    let gen = dsh_core::mux::MuxGeneration {
        number: 1,
        client_id: "c".into(),
        home: "h".into(),
    };
    let scope = CompanionPromptScope {
        generation: gen.clone(),
        follow_epoch: 1,
        session_scope: "w".into(),
        instance_id: "i1".into(),
        session_id: "s1".into(),
    };
    let commit = CompanionPromptCommit::new(scope.clone(), "req-1", vec!["e1".into()]).unwrap();
    let event = dsh_client::model::DshEvent::Log(dsh_client::model::SessionLogEvent::from_json(Some(
        &json!({
            "seq": 3, "time": 30, "type": "user/message",
            "data": {
                "id": "m1", "role": "user",
                "content": [{"type": "text", "text": "hi"}],
                "source": {"kind": "user", "rpcId": "req-1"}
            }
        }),
    )));
    assert_eq!(commit.committed_event_ids(&event, &scope, &scope, &gen, 1), vec!["e1".to_string()]);
    // Wrong request id: no commit.
    let other = dsh_client::model::DshEvent::Log(dsh_client::model::SessionLogEvent::from_json(Some(
        &json!({
            "seq": 3, "time": 30, "type": "user/message",
            "data": {
                "id": "m1", "role": "user",
                "content": [{"type": "text", "text": "hi"}],
                "source": {"kind": "user", "rpcId": "req-2"}
            }
        }),
    )));
    assert!(commit.committed_event_ids(&other, &scope, &scope, &gen, 1).is_empty());
}
