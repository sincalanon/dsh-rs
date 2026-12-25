//! Session deletion, export naming, speech, and todo folding.

use dsh_client::model::*;
use dsh_client::session_export::session_log_zip_name;
use dsh_client::todos::fold_todos;
use serde_json::json;

#[test]
fn zip_name_sanitizes_session_id() {
    assert_eq!(session_log_zip_name("abc-123"), "dsh-session-abc-123.zip");
    assert_eq!(session_log_zip_name("a/b c"), "dsh-session-a_b_c.zip");
}

#[test]
fn fold_todos_replaces_and_clears_on_turn_start() {
    let mut projections = SessionProjections::empty();
    projections.values.insert(
        "todos".into(),
        json!([{"content": "seeded", "status": "pending"}]),
    );
    projections.as_of_seq = 1;
    let events = vec![
        SessionLogEvent::from_json(Some(&json!({
            "seq": 2, "time": 20, "type": "todo/write",
            "data": {"todos": [{"content": "new", "status": "in_progress"}]}
        }))),
        SessionLogEvent::from_json(Some(&json!({
            "seq": 3, "time": 30, "type": "turn/start", "data": {"turn": 1}
        }))),
    ];
    assert!(fold_todos(&projections, &events).is_none());

    let mut projections = SessionProjections::empty();
    projections.values.insert(
        "todos".into(),
        json!([{"content": "seeded", "status": "pending"}]),
    );
    projections.as_of_seq = 1;
    let events = vec![SessionLogEvent::from_json(Some(&json!({
        "seq": 2, "time": 20, "type": "todo/write",
        "data": {"todos": [{"content": "new", "status": "in_progress"}]}
    })))];
    let todos = fold_todos(&projections, &events).unwrap();
    assert_eq!(todos[0].content, "new");
    assert_eq!(todos[0].status, "in_progress");
}

#[test]
fn speech_catalog_parses_providers() {
    let catalog = dsh_client::speech::SpeechCatalog::from_json(&json!({
        "providers": [{
            "id": "whisper", "name": "Whisper", "kind": "local",
            "languages": ["en", "zh"], "needsPrepare": true, "prepared": false,
            "downloadSources": ["huggingface", "modelscope"]
        }],
        "selectedProviderId": "whisper",
        "language": "en"
    }))
    .unwrap();
    assert_eq!(catalog.providers.len(), 1);
    assert_eq!(catalog.providers[0].id, "whisper");
    assert!(catalog.providers[0].needs_prepare);
    assert_eq!(catalog.selected_provider_id.as_deref(), Some("whisper"));
}
