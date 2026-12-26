//! Model-channel and loopback-gateway operations on [`AgentChannel`],
//! ported from `packages/dsh_client`'s `agent_backends_channels_api.dart`
//! and the channel models of `agent_host_ops.dart`.

use crate::agent_channel::AgentChannel;
use dsh_core::error::DshResult;
use dsh_core::json::{as_bool, as_int, as_list, as_list_or_empty, as_string, as_string_list};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::time::Duration;

fn non_empty(value: Option<&Value>) -> Option<String> {
    as_string(value).filter(|s| !s.is_empty()).map(str::to_string)
}

fn string_map(map: &Map<String, Value>, key: &str) -> HashMap<String, String> {
    map.get(key)
        .and_then(|v| v.as_object())
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| as_string(Some(v)).map(|s| (k.clone(), s.to_string())))
                .collect()
        })
        .unwrap_or_default()
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AgentGatewayRoute {
    pub backend: String,
    pub channel_id: Option<String>,
    pub channel_name: Option<String>,
    pub upstream_protocol: Option<String>,
    pub translated: bool,
    pub requests: i64,
    pub failovers: i64,
    pub last_error: Option<String>,
    pub last_latency_ms: Option<i64>,
}

impl AgentGatewayRoute {
    pub fn from_json(json: &Value) -> Self {
        let map = json.as_object();
        AgentGatewayRoute {
            backend: as_string(map.and_then(|m| m.get("backend"))).unwrap_or("").to_string(),
            channel_id: as_string(map.and_then(|m| m.get("channelId"))).map(str::to_string),
            channel_name: as_string(map.and_then(|m| m.get("channelName"))).map(str::to_string),
            upstream_protocol: as_string(map.and_then(|m| m.get("upstreamProtocol"))).map(str::to_string),
            translated: as_bool(map.and_then(|m| m.get("translated"))).unwrap_or(false),
            requests: as_int(map.and_then(|m| m.get("requests"))).unwrap_or(0),
            failovers: as_int(map.and_then(|m| m.get("failovers"))).unwrap_or(0),
            last_error: as_string(map.and_then(|m| m.get("lastError"))).map(str::to_string),
            last_latency_ms: map
                .and_then(|m| m.get("lastLatencyMs"))
                .and_then(|v| v.as_f64())
                .map(|n| n.round() as i64),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentGatewayStatus {
    pub running: bool,
    pub host: String,
    pub port: i64,
    pub routes: Vec<AgentGatewayRoute>,
}

impl AgentGatewayStatus {
    pub fn from_json(json: &Value) -> Self {
        let map = json.as_object();
        AgentGatewayStatus {
            running: as_bool(map.and_then(|m| m.get("running"))).unwrap_or(false),
            host: non_empty(map.and_then(|m| m.get("host"))).unwrap_or_else(|| "127.0.0.1".into()),
            port: as_int(map.and_then(|m| m.get("port"))).unwrap_or(0),
            routes: as_list_or_empty(map.and_then(|m| m.get("routes")))
                .iter()
                .map(AgentGatewayRoute::from_json)
                .collect(),
        }
    }

    pub fn route_for(&self, backend: &str) -> Option<&AgentGatewayRoute> {
        self.routes.iter().find(|r| r.backend == backend)
    }
}

/// A model channel the Host keeps: one API key, the addresses it answers on
/// and its models, entered once and handed to whichever agents can use it.
/// The Host never sends the key back: `key_tail` is its last four characters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelChannel {
    pub id: String,
    pub name: String,
    /// The address it answers on, per protocol: `anthropic`, `openai`,
    /// `responses`, `gemini` (empty: Google's own).
    pub endpoints: HashMap<String, String>,
    pub models: Vec<String>,
    pub key_tail: Option<String>,
    /// The provider of pi's own this is the key of, when it is one.
    pub pi_provider: Option<String>,
    /// The DSH engine route it was also given to (the App manages that one).
    pub dsh: Option<String>,
    /// The agents that can run on it, and the ones that do.
    pub fits: HashSet<String>,
    pub uses: HashSet<String>,
    pub note: String,
    /// Optional per-slot model overrides (`default`, `opus`, `sonnet`, `haiku`, `fast`, `subagent`).
    pub model_slots: HashMap<String, String>,
    /// Upstream auth header style: `auto`, `bearer`, `x-api-key` or `x-goog-api-key`.
    pub auth_header: String,
    pub headers: HashMap<String, String>,
    pub extra_env: HashMap<String, String>,
    /// `gateway` (Host loopback proxy) or `direct` (direct CLI config/env).
    pub transport: String,
    pub fallback_ids: Vec<String>,
    pub has_key: bool,
}

impl ModelChannel {
    pub fn from_json(json: &Value) -> Self {
        let map = json.as_object();
        let key_tail = as_string(map.and_then(|m| m.get("keyTail"))).map(str::to_string);
        let has_key_from_tail = key_tail.as_deref().is_some_and(|t| !t.is_empty());
        ModelChannel {
            id: as_string(map.and_then(|m| m.get("id"))).unwrap_or("").to_string(),
            name: as_string(map.and_then(|m| m.get("name"))).unwrap_or("").to_string(),
            endpoints: string_map(&map.cloned().unwrap_or_default(), "endpoints"),
            models: as_string_list(map.and_then(|m| m.get("models"))),
            key_tail,
            pi_provider: as_string(map.and_then(|m| m.get("piProvider"))).map(str::to_string),
            dsh: as_string(map.and_then(|m| m.get("dsh"))).map(str::to_string),
            fits: as_string_list(map.and_then(|m| m.get("fits"))).into_iter().collect(),
            uses: as_string_list(map.and_then(|m| m.get("uses"))).into_iter().collect(),
            note: as_string(map.and_then(|m| m.get("note"))).unwrap_or("").to_string(),
            model_slots: string_map(&map.cloned().unwrap_or_default(), "modelSlots"),
            auth_header: non_empty(map.and_then(|m| m.get("authHeader"))).unwrap_or_else(|| "auto".into()),
            headers: string_map(&map.cloned().unwrap_or_default(), "headers"),
            extra_env: string_map(&map.cloned().unwrap_or_default(), "extraEnv"),
            transport: non_empty(map.and_then(|m| m.get("transport"))).unwrap_or_else(|| "direct".into()),
            fallback_ids: as_string_list(map.and_then(|m| m.get("fallbackIds"))),
            has_key: as_bool(map.and_then(|m| m.get("hasKey"))).unwrap_or(has_key_from_tail),
        }
    }
}

/// An agent a channel can be handed to. `many`: it holds several at once
/// (pi); otherwise it runs on one, or on its own `account` sign-in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelChannelTarget {
    pub backend: String,
    pub label: String,
    pub installed: bool,
    pub many: bool,
    pub active: Option<String>,
    pub account: Option<String>,
    pub oauth: String,
    pub oauth_detail: Option<String>,
    pub native_protocol: String,
    pub gateway_active: bool,
    pub live_count: i64,
}

impl ModelChannelTarget {
    pub fn from_json(json: &Value) -> Self {
        let map = json.as_object();
        let backend = as_string(map.and_then(|m| m.get("backend")))
            .or_else(|| as_string(map.and_then(|m| m.get("id"))))
            .unwrap_or("")
            .to_string();
        let account = as_string(map.and_then(|m| m.get("account"))).map(str::to_string);
        ModelChannelTarget {
            backend: backend.clone(),
            label: as_string(map.and_then(|m| m.get("label"))).unwrap_or("").to_string(),
            installed: as_bool(map.and_then(|m| m.get("installed"))).unwrap_or(false),
            many: map.and_then(|m| m.get("mode")).and_then(Value::as_str) == Some("many"),
            active: as_string(map.and_then(|m| m.get("active"))).map(str::to_string),
            account: account.clone(),
            oauth: non_empty(map.and_then(|m| m.get("oauth")))
                .or_else(|| account.as_deref().filter(|s| !s.is_empty()).map(str::to_string))
                .unwrap_or_else(|| "unknown".into()),
            oauth_detail: as_string(map.and_then(|m| m.get("oauthDetail"))).map(str::to_string),
            native_protocol: non_empty(map.and_then(|m| m.get("nativeProtocol"))).unwrap_or_else(|| {
                match backend.as_str() {
                    "claude" => "anthropic".into(),
                    "codex" => "responses".into(),
                    "acp:agy" | "acp:gemini" => "gemini".into(),
                    "acp:qwen" => "openai".into(),
                    _ => "multi".into(),
                }
            }),
            gateway_active: as_bool(map.and_then(|m| m.get("gatewayActive"))).unwrap_or(false),
            live_count: as_int(map.and_then(|m| m.get("liveCount"))).unwrap_or(0),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModelChannels {
    pub channels: Vec<ModelChannel>,
    pub targets: Vec<ModelChannelTarget>,
    pub gateway: Option<AgentGatewayStatus>,
}

impl ModelChannels {
    pub fn from_json(json: &Value) -> Self {
        let map = json.as_object();
        ModelChannels {
            channels: as_list_or_empty(map.and_then(|m| m.get("channels")))
                .iter()
                .map(ModelChannel::from_json)
                .collect(),
            targets: as_list_or_empty(map.and_then(|m| m.get("targets")))
                .iter()
                .map(ModelChannelTarget::from_json)
                .collect(),
            gateway: map
                .and_then(|m| m.get("gateway"))
                .and_then(|v| v.as_object())
                .map(|_| AgentGatewayStatus::from_json(map.and_then(|m| m.get("gateway")).unwrap())),
        }
    }

    /// The channel `backend` runs on, for an agent that runs on one.
    pub fn used_by(&self, backend: &str) -> Option<&ModelChannel> {
        self.channels
            .iter()
            .find(|c| c.uses.contains(backend))
    }
}

/// Outcome of switching a backend's active channel (or returning it to OAuth).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelChannelUseResult {
    pub state: ModelChannels,
    pub hot_switched: bool,
    pub restart_required: bool,
    pub closed_live: i64,
}

impl ModelChannelUseResult {
    pub fn from_json(json: &Value) -> Self {
        let map = json.as_object();
        let state_source = map
            .and_then(|m| m.get("state"))
            .and_then(|v| v.as_object())
            .map(|_| map.and_then(|m| m.get("state")).unwrap())
            .unwrap_or(json);
        ModelChannelUseResult {
            state: ModelChannels::from_json(state_source),
            hot_switched: as_bool(map.and_then(|m| m.get("hotSwitched"))).unwrap_or(false),
            restart_required: as_bool(map.and_then(|m| m.get("restartRequired"))).unwrap_or(false),
            closed_live: as_int(map.and_then(|m| m.get("closedLive"))).unwrap_or(0),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelChannelTestResult {
    pub ok: bool,
    pub status: Option<i64>,
    pub latency_ms: Option<i64>,
    pub method: Option<String>,
    pub protocol: Option<String>,
    pub model_count: Option<i64>,
    pub models: Vec<String>,
    pub error: Option<String>,
    pub hint: Option<String>,
}

impl ModelChannelTestResult {
    pub fn from_json(json: &Value) -> Self {
        let map = json.as_object();
        let models = as_string_list(map.and_then(|m| m.get("models")));
        ModelChannelTestResult {
            ok: as_bool(map.and_then(|m| m.get("ok"))).unwrap_or(false),
            status: as_int(map.and_then(|m| m.get("status"))),
            latency_ms: map
                .and_then(|m| m.get("latencyMs"))
                .and_then(|v| v.as_f64())
                .map(|n| n.round() as i64),
            method: as_string(map.and_then(|m| m.get("method"))).map(str::to_string),
            protocol: as_string(map.and_then(|m| m.get("protocol"))).map(str::to_string),
            model_count: as_int(map.and_then(|m| m.get("modelCount"))).or_else(|| {
                map.and_then(|m| m.get("models"))
                    .and_then(|v| v.as_array())
                    .map(|a| a.len() as i64)
            }),
            models,
            error: as_string(map.and_then(|m| m.get("error"))).map(str::to_string),
            hint: as_string(map.and_then(|m| m.get("hint"))).map(str::to_string),
        }
    }
}

impl AgentChannel {
    /// The Host's model channels, target agents, and optional loopback
    /// gateway status.
    pub async fn model_channels(&self) -> DshResult<ModelChannels> {
        let value = self.request("channels", Default::default(), Duration::from_secs(90)).await?;
        Ok(ModelChannels::from_json(&value))
    }

    /// Creates a channel (no `id`; `key` required) or replaces one whole:
    /// the stored key is kept when `key` is `None`. Optional fields are only
    /// sent when explicitly provided, keeping older Hosts unaffected.
    #[allow(clippy::too_many_arguments)]
    pub async fn save_model_channel(
        &self,
        id: Option<&str>,
        name: &str,
        endpoints: &HashMap<String, String>,
        models: &[String],
        key: Option<&str>,
        pi_provider: Option<&str>,
        note: Option<&str>,
        model_slots: Option<&HashMap<String, String>>,
        auth_header: Option<&str>,
        headers: Option<&HashMap<String, String>>,
        extra_env: Option<&HashMap<String, String>>,
        transport: Option<&str>,
        fallback_ids: Option<&[String]>,
    ) -> DshResult<ModelChannel> {
        let mut args = Map::new();
        if let Some(id) = id {
            args.insert("channelId".into(), Value::String(id.into()));
        }
        args.insert("name".into(), Value::String(name.into()));
        args.insert(
            "endpoints".into(),
            Value::Object(
                endpoints
                    .iter()
                    .map(|(k, v)| (k.clone(), Value::String(v.clone())))
                    .collect(),
            ),
        );
        args.insert(
            "models".into(),
            Value::Array(models.iter().map(|m| Value::String(m.clone())).collect()),
        );
        if let Some(key) = key {
            args.insert("key".into(), Value::String(key.into()));
        }
        if let Some(pi_provider) = pi_provider {
            args.insert("piProvider".into(), Value::String(pi_provider.into()));
        }
        if let Some(note) = note {
            args.insert("note".into(), Value::String(note.into()));
        }
        if let Some(model_slots) = model_slots {
            args.insert(
                "modelSlots".into(),
                Value::Object(
                    model_slots
                        .iter()
                        .map(|(k, v)| (k.clone(), Value::String(v.clone())))
                        .collect(),
                ),
            );
        }
        if let Some(auth_header) = auth_header {
            args.insert("authHeader".into(), Value::String(auth_header.into()));
        }
        if let Some(headers) = headers {
            args.insert(
                "headers".into(),
                Value::Object(
                    headers
                        .iter()
                        .map(|(k, v)| (k.clone(), Value::String(v.clone())))
                        .collect(),
                ),
            );
        }
        if let Some(extra_env) = extra_env {
            args.insert(
                "extraEnv".into(),
                Value::Object(
                    extra_env
                        .iter()
                        .map(|(k, v)| (k.clone(), Value::String(v.clone())))
                        .collect(),
                ),
            );
        }
        if let Some(transport) = transport {
            args.insert("transport".into(), Value::String(transport.into()));
        }
        if let Some(fallback_ids) = fallback_ids {
            args.insert(
                "fallbackIds".into(),
                Value::Array(fallback_ids.iter().map(|s| Value::String(s.clone())).collect()),
            );
        }
        let value = self
            .request("channel-save", args, Duration::from_secs(2 * 60))
            .await?;
        Ok(ModelChannel::from_json(
            value.as_object().and_then(|m| m.get("channel")).unwrap_or(&value),
        ))
    }

    /// Hands the channel to `backend`, or takes it back. An agent that runs
    /// on one route switches to it; taken back, it returns to its account
    /// sign-in.
    pub async fn use_model_channel(
        &self,
        id: &str,
        backend: &str,
        on: bool,
    ) -> DshResult<ModelChannel> {
        let value = self
            .request(
                "channel-use",
                json!({"channelId": id, "backend": backend, "on": on})
                    .as_object()
                    .unwrap()
                    .clone(),
                Duration::from_secs(2 * 60),
            )
            .await?;
        if let Some(channel) = value.as_object().and_then(|m| m.get("channel")) {
            return Ok(ModelChannel::from_json(channel));
        }
        let channels = ModelChannels::from_json(&value);
        channels
            .channels
            .into_iter()
            .find(|c| c.id == id)
            .ok_or_else(|| dsh_core::error::DshError::Protocol("channel not in reply".into()))
    }

    /// Switches `backend` to `channel_id`, or back to its official OAuth
    /// sign-in when `channel_id` is `None`. With `restart_live`, live
    /// sessions of `backend` that require a restart are closed so new ones
    /// pick up the route.
    pub async fn switch_model_channel(
        &self,
        channel_id: Option<&str>,
        backend: &str,
        restart_live: bool,
    ) -> DshResult<ModelChannelUseResult> {
        let value = self
            .request(
                "channel-use",
                json!({
                    "channelId": channel_id,
                    "backend": backend,
                    "on": channel_id.is_some(),
                    "restartLive": restart_live,
                })
                .as_object()
                .unwrap()
                .clone(),
                Duration::from_secs(2 * 60),
            )
            .await?;
        Ok(ModelChannelUseResult::from_json(&value))
    }

    /// Forgets the channel, taking it back from every agent first.
    pub async fn remove_model_channel(&self, id: &str) -> DshResult<()> {
        self.request(
            "channel-remove",
            json!({"channelId": id}).as_object().unwrap().clone(),
            Duration::from_secs(2 * 60),
        )
        .await?;
        Ok(())
    }

    /// The models the service at `endpoints` lists, asked by the Host with
    /// `key`, or with the saved channel's key when `channel_id` (or legacy
    /// `id`) is given. When `endpoints` is empty for a saved channel,
    /// `endpoints` is omitted so the Host queries the channel's stored
    /// endpoints. Throws `agent-backends/models-unavailable` when none are
    /// listed.
    pub async fn list_channel_models(
        &self,
        endpoints: &HashMap<String, String>,
        key: Option<&str>,
        id: Option<&str>,
        channel_id: Option<&str>,
        auth_header: Option<&str>,
        headers: Option<&HashMap<String, String>>,
    ) -> DshResult<Vec<String>> {
        let resolved_id = channel_id.or(id);
        let omit_endpoints = resolved_id.is_some_and(|r| !r.is_empty()) && endpoints.is_empty();
        let mut args = Map::new();
        if let Some(resolved_id) = resolved_id {
            args.insert("channelId".into(), Value::String(resolved_id.into()));
        }
        if !omit_endpoints {
            args.insert(
                "endpoints".into(),
                Value::Object(
                    endpoints
                        .iter()
                        .map(|(k, v)| (k.clone(), Value::String(v.clone())))
                        .collect(),
                ),
            );
        }
        if let Some(key) = key {
            args.insert("key".into(), Value::String(key.into()));
        }
        if let Some(auth_header) = auth_header {
            args.insert("authHeader".into(), Value::String(auth_header.into()));
        }
        if let Some(headers) = headers {
            args.insert(
                "headers".into(),
                Value::Object(
                    headers
                        .iter()
                        .map(|(k, v)| (k.clone(), Value::String(v.clone())))
                        .collect(),
                ),
            );
        }
        let value = self
            .request("channel-models", args, Duration::from_secs(40))
            .await?;
        Ok(value
            .as_object()
            .and_then(|m| m.get("models"))
            .and_then(|v| v.as_array())
            .map(|list| {
                list.iter()
                    .filter_map(|v| as_string(Some(v)).map(str::to_string))
                    .collect()
            })
            .unwrap_or_default())
    }

    /// Records the DSH engine route the App also gave the channel to
    /// (`None`: none any more).
    pub async fn note_model_channel_dsh(
        &self,
        id: &str,
        route: Option<&str>,
    ) -> DshResult<ModelChannel> {
        let value = self
            .request(
                "channel-dsh",
                json!({"channelId": id, "route": route})
                    .as_object()
                    .unwrap()
                    .clone(),
                Duration::from_secs(90),
            )
            .await?;
        Ok(ModelChannel::from_json(
            value.as_object().and_then(|m| m.get("channel")).unwrap_or(&value),
        ))
    }

    /// Probes reachability and latency for a saved `channel_id` or unsaved
    /// endpoint draft. `probe` is `auto`, `models` or `chat`.
    #[allow(clippy::too_many_arguments)]
    pub async fn test_model_channel(
        &self,
        channel_id: Option<&str>,
        protocol: Option<&str>,
        base_url: Option<&str>,
        key: Option<&str>,
        model: Option<&str>,
        auth_header: Option<&str>,
        headers: Option<&HashMap<String, String>>,
        probe: &str,
    ) -> DshResult<ModelChannelTestResult> {
        let mut args = Map::new();
        if let Some(channel_id) = channel_id {
            args.insert("channelId".into(), Value::String(channel_id.into()));
        }
        if let Some(protocol) = protocol {
            args.insert("protocol".into(), Value::String(protocol.into()));
        }
        if let Some(base_url) = base_url {
            args.insert("baseUrl".into(), Value::String(base_url.into()));
        }
        if let Some(key) = key {
            args.insert("key".into(), Value::String(key.into()));
        }
        if let Some(model) = model {
            args.insert("model".into(), Value::String(model.into()));
        }
        if let Some(auth_header) = auth_header {
            args.insert("authHeader".into(), Value::String(auth_header.into()));
        }
        if let Some(headers) = headers {
            args.insert(
                "headers".into(),
                Value::Object(
                    headers
                        .iter()
                        .map(|(k, v)| (k.clone(), Value::String(v.clone())))
                        .collect(),
                ),
            );
        }
        args.insert("probe".into(), Value::String(probe.into()));
        let value = self
            .request("channel-test", args, Duration::from_secs(40))
            .await?;
        Ok(ModelChannelTestResult::from_json(&value))
    }

    /// Current runtime status and per-backend route stats of the Host's
    /// loopback gateway.
    pub async fn gateway_status(&self) -> DshResult<AgentGatewayStatus> {
        let value = self
            .request("gateway-status", Default::default(), Duration::from_secs(90))
            .await?;
        Ok(AgentGatewayStatus::from_json(&value))
    }
}
