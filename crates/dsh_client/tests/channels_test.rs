//! Model channel and gateway models.

use dsh_client::channels::*;
use serde_json::json;

#[test]
fn model_channel_parses() {
    let channel = ModelChannel::from_json(&json!({
        "id": "c1", "name": "DeepSeek", "keyTail": "abcd",
        "endpoints": {"anthropic": "https://api.example"},
        "models": ["deepseek-chat"], "fits": ["claude"], "uses": ["claude"],
        "transport": "gateway"
    }));
    assert_eq!(channel.id, "c1");
    assert!(channel.has_key);
    assert_eq!(channel.endpoints.get("anthropic").unwrap(), "https://api.example");
    assert!(channel.uses.contains("claude"));
}

#[test]
fn model_channel_target_native_protocol_defaults() {
    let claude = ModelChannelTarget::from_json(&json!({"backend": "claude", "label": "Claude"}));
    assert_eq!(claude.native_protocol, "anthropic");
    let codex = ModelChannelTarget::from_json(&json!({"backend": "codex", "label": "Codex"}));
    assert_eq!(codex.native_protocol, "responses");
    let other = ModelChannelTarget::from_json(&json!({"backend": "acp:foo", "label": "Foo"}));
    assert_eq!(other.native_protocol, "multi");
}

#[test]
fn model_channels_used_by() {
    let channels = ModelChannels::from_json(&json!({
        "channels": [{"id": "c1", "name": "X", "uses": ["claude"]}],
        "targets": [{"backend": "claude", "label": "Claude"}],
        "gateway": {"running": true, "host": "127.0.0.1", "port": 8080,
                    "routes": [{"backend": "claude", "channelId": "c1"}]}
    }));
    assert_eq!(channels.used_by("claude").unwrap().id, "c1");
    assert!(channels.gateway.unwrap().running);
}

#[test]
fn model_channel_use_result_state() {
    let result = ModelChannelUseResult::from_json(&json!({
        "state": {"channels": [], "targets": []},
        "hotSwitched": true, "closedLive": 2
    }));
    assert!(result.hot_switched);
    assert_eq!(result.closed_live, 2);
}

#[test]
fn model_channel_test_result() {
    let result = ModelChannelTestResult::from_json(&json!({
        "ok": true, "status": 200, "latencyMs": 42.6,
        "models": ["a", "b"]
    }));
    assert!(result.ok);
    assert_eq!(result.latency_ms, Some(43));
    assert_eq!(result.model_count, Some(2));
}

#[test]
fn gateway_status_route_for() {
    let status = AgentGatewayStatus::from_json(&json!({
        "running": true, "host": "127.0.0.1", "port": 9090,
        "routes": [{"backend": "claude", "channelId": "c1", "requests": 5}]
    }));
    assert_eq!(status.route_for("claude").unwrap().requests, 5);
    assert!(status.route_for("codex").is_none());
}
