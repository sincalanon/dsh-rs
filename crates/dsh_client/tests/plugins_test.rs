//! Plugin management models and event mapping.

use dsh_client::plugins::*;
use serde_json::json;

#[test]
fn localized_text_resolves_by_language() {
    let text = LocalizedText::from_json(&json!({
        "zh": "中文标题",
        "en": "English title",
        "zh-CN": "简体中文"
    }))
    .unwrap();
    assert_eq!(text.resolve("zh"), "中文标题");
    assert_eq!(text.resolve("zh-CN"), "简体中文");
    assert_eq!(text.resolve("en-US"), "English title");
    assert_eq!(text.resolve("fr"), "English title");
}

#[test]
fn localized_text_plain_fallback_by_script() {
    let chinese = LocalizedText::from_json(&json!({"": "中文说明", "en": "English"}));
    assert_eq!(chinese.unwrap().resolve("zh"), "中文说明");
    let latin = LocalizedText::from_json(&json!({"": "Plain text", "zh": "中文"}));
    assert_eq!(latin.unwrap().resolve("zh"), "中文");
}

#[test]
fn bundle_parses_install_target() {
    let bundle = PluginBundle::from_json(&json!({
        "name": "weather",
        "official": true,
        "availability": "missing",
        "installTarget": {"spec": "dsh-weather@1.2.3", "version": "1.2.3"},
        "meta": {"title": {"zh": "天气", "en": "Weather"}},
        "rows": [{"rowId": "r1", "moduleName": "@dsh/weather", "entryId": "include:weather"}]
    }));
    assert!(bundle.is_on_demand());
    assert_eq!(bundle.install_target_spec.as_deref(), Some("dsh-weather@1.2.3"));
    assert_eq!(bundle.title("zh"), "天气");
    assert_eq!(bundle.rows[0].entry_id.as_deref(), Some("include:weather"));
}

#[test]
fn operation_result_success_states() {
    let applied = PluginOperationResult::from_json(&json!({
        "changed": true, "application": "applied", "target": "x"
    }));
    assert!(applied.succeeded());
    assert!(!applied.needs_restart());
    let restart = PluginOperationResult::from_json(&json!({
        "application": "restart-required", "restartReason": "no-hmr"
    }));
    assert!(restart.needs_restart());
    assert!(restart.succeeded());
}

#[test]
fn inspection_refused_vs_accepted() {
    let refused = PluginInspection::from_json(&json!({
        "status": "refused", "problem": "not-found", "reason": "gone"
    }));
    assert!(matches!(refused, PluginInspection::Refused { .. }));
    let accepted = PluginInspection::from_json(&json!({
        "kind": "registry", "name": "dsh-x", "version": "1.0.0", "bundle": true
    }));
    assert!(matches!(accepted, PluginInspection::Accepted { bundle: Some(true), .. }));
}

#[test]
fn plugin_manager_event_mapping() {
    let event = dsh_core::model::HostEvent::from_frame(&json!({
        "type": "emit",
        "event": "plugin-manager/install-state",
        "args": [{
            "requestId": "req-1", "phase": "installing",
            "attempt": {"registry": "https://registry.example", "index": 1, "total": 2}
        }]
    }));
    let mapped = PluginManagerEvent::from_host_event(&event).unwrap();
    match mapped {
        PluginManagerEvent::InstallState {
            request_id,
            phase,
            registry,
            attempt_index,
            attempt_total,
        } => {
            assert_eq!(request_id, "req-1");
            assert_eq!(phase, "installing");
            assert_eq!(registry.as_deref(), Some("https://registry.example"));
            assert_eq!(attempt_index, Some(1));
            assert_eq!(attempt_total, Some(2));
        }
        other => panic!("expected InstallState, got {other:?}"),
    }
    let other = dsh_core::model::HostEvent::from_frame(&json!({
        "type": "emit", "event": "api-session/status", "args": ["s1", true]
    }));
    assert!(PluginManagerEvent::from_host_event(&other).is_none());
}
