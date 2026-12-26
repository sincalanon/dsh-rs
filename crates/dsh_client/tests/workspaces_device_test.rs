//! Workspaces and device hub models.

use dsh_client::device_hub::*;
use dsh_client::workspaces::*;
use serde_json::json;

#[test]
fn directory_level_parses_crumbs_and_entries() {
    let level = DirectoryLevel::from_json(&json!({
        "path": "/home/user",
        "home": "/home/user",
        "crumbs": [
            {"name": "/", "path": "/"},
            {"name": "home", "path": "/home"},
            {"name": "user", "path": "/home/user"}
        ],
        "entries": [
            {"name": "docs", "path": "/home/user/docs"},
            {"name": ".hidden", "path": "/home/user/.hidden", "hidden": true}
        ],
        "canCreateDirectory": true
    }));
    assert_eq!(level.name(), "user");
    assert_eq!(level.parent().unwrap().name, "home");
    assert!(level.can_create_directory);
    assert_eq!(level.entries.len(), 2);
    assert!(level.entries[1].hidden);
}

#[test]
fn directory_level_synthesizes_crumb() {
    let level = DirectoryLevel::from_json(&json!({"path": "/tmp", "home": "/root", "entries": []}));
    assert_eq!(level.crumbs.len(), 1);
    assert_eq!(level.crumbs[0].path, "/tmp");
    assert!(level.parent().is_none());
}

#[test]
fn workspace_parses() {
    let ws = Workspace::from_json(Some(&json!({
        "workspaceId": "w1", "path": "/proj", "title": "Project", "sessionIds": ["s1", "s2"]
    })));
    assert_eq!(ws.workspace_id, "w1");
    assert_eq!(ws.session_ids, vec!["s1", "s2"]);
}

#[test]
fn device_info_strict_parse() {
    let device = DeviceInfo::from_json(Some(&json!({
        "id": "d1", "kind": "phone", "secure": true,
        "states": [{"source": "dsh/gateway", "status": "live"}],
        "model": "Pixel 8"
    })))
    .unwrap();
    assert!(device.live());
    assert_eq!(device.model.as_deref(), Some("Pixel 8"));
    // Missing `secure` is a protocol error.
    assert!(DeviceInfo::from_json(Some(&json!({"id": "d1", "kind": "phone", "states": []}))).is_err());
}

#[test]
fn device_hub_list_and_logout() {
    let list = DeviceHubList::from_json(Some(&json!({
        "devices": [{"id": "d1", "kind": "web", "secure": false, "states": []}],
        "asOf": 1700000000000_i64
    })))
    .unwrap();
    assert_eq!(list.devices.len(), 1);
    assert_eq!(list.as_of_ms, Some(1700000000000));

    let result = DeviceLogoutResult::from_json(Some(&json!({
        "status": "completed", "deviceId": "d1",
        "issuers": [{"issuer": "https://id.example", "state": "revoked"}]
    })))
    .unwrap();
    assert!(matches!(result, DeviceLogoutResult::Completed { .. }));
}
