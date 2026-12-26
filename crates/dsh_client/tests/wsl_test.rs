//! WSL discovery models.

use dsh_client::agent_backends::*;
use serde_json::json;

#[test]
fn wsl_snapshot_parses_distros() {
    let snapshot = AgentWslSnapshot::from_json(Some(&json!({
        "available": true, "enabled": true,
        "distros": [{
            "name": "Ubuntu", "state": "running", "probedAt": 1700000000000_i64,
            "clis": [{"backendId": "claude", "command": "claude", "executablePath": "/usr/bin/claude", "version": "1.0"}]
        }]
    })))
    .unwrap();
    assert!(snapshot.has_running_distros());
    assert!(snapshot.has_clis());
    assert_eq!(snapshot.distros[0].clis[0].backend_id, "claude");
}

#[test]
fn wsl_match_state() {
    let running = AgentWslMatch::from_json(&json!({
        "distro": "Ubuntu", "executablePath": "/usr/bin/claude", "state": "running"
    }))
    .unwrap();
    assert!(running.is_running());
    let asleep = AgentWslMatch::from_json(&json!({
        "distro": "Debian", "executablePath": "/usr/bin/codex", "state": "asleep"
    }))
    .unwrap();
    assert!(asleep.is_asleep());
}

#[test]
fn backend_path_result_carries_item() {
    let result = AgentBackendPathResult::from_json(&json!({
        "backend": "claude", "overridePath": "/custom/claude",
        "item": {"id": "claude", "label": "Claude", "kind": "native", "installed": true}
    }))
    .unwrap();
    assert_eq!(result.backend, "claude");
    assert_eq!(result.override_path.as_deref(), Some("/custom/claude"));
    assert!(result.item.is_some());
}
