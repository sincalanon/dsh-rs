//! Provider and model configuration over `settings/*` and `llm/*`, ported
//! from `packages/dsh_client`'s `providers_api.dart` and
//! `engine_settings_api.dart`.
//!
//! Settings are manipulated as path-based ops (`set`/`unset`) against a
//! namespace view; the Host validates and returns the new revision.
//! `ProviderSettings` keeps the raw resolved `value` map and offers typed
//! accessors for the `providers.<route>` entries a UI needs.

use crate::DshClient;
use dsh_core::error::DshResult;
use dsh_core::json::{as_int, as_list_or_empty, as_map_or_empty, as_string};

fn map_of(value: Option<&Value>) -> Option<&Map<String, Value>> {
    match value {
        Some(Value::Object(m)) => Some(m),
        _ => None,
    }
}
use serde_json::{json, Map, Value};
use std::time::Duration;

pub const PI_AI_SETTINGS_NS: &str = "llm-pi-ai";

/// `^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$`: lower-case letters, digits and single
/// hyphens, starting with a letter.
pub fn is_provider_route(route: &str) -> bool {
    let mut chars = route.chars();
    match chars.next() {
        Some(c) if c.is_ascii_lowercase() => {}
        _ => return false,
    }
    let mut prev_hyphen = false;
    for c in chars {
        if c == '-' {
            if prev_hyphen {
                return false;
            }
            prev_hyphen = true;
        } else if c.is_ascii_lowercase() || c.is_ascii_digit() {
            prev_hyphen = false;
        } else {
            return false;
        }
    }
    !prev_hyphen
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderApi {
    OpenaiCompletions,
    OpenaiResponses,
    AnthropicMessages,
}

impl ProviderApi {
    pub fn wire(&self) -> &'static str {
        match self {
            ProviderApi::OpenaiCompletions => "openai-completions",
            ProviderApi::OpenaiResponses => "openai-responses",
            ProviderApi::AnthropicMessages => "anthropic-messages",
        }
    }

    pub fn from_wire(wire: &str) -> Option<Self> {
        match wire {
            "openai-completions" => Some(ProviderApi::OpenaiCompletions),
            "openai-responses" => Some(ProviderApi::OpenaiResponses),
            "anthropic-messages" => Some(ProviderApi::AnthropicMessages),
            _ => None,
        }
    }
}

/// One `settings/mutate` operation.
#[derive(Debug, Clone, PartialEq)]
pub enum SettingsOp {
    Set { path: Vec<String>, value: Value },
    Unset { path: Vec<String> },
}

impl SettingsOp {
    pub fn to_json(&self) -> Map<String, Value> {
        match self {
            SettingsOp::Set { path, value } => {
                let mut map = Map::new();
                map.insert("op".into(), Value::String("set".into()));
                map.insert(
                    "path".into(),
                    Value::Array(path.iter().map(|p| Value::String(p.clone())).collect()),
                );
                map.insert("value".into(), value.clone());
                map
            }
            SettingsOp::Unset { path } => {
                let mut map = Map::new();
                map.insert("op".into(), Value::String("unset".into()));
                map.insert(
                    "path".into(),
                    Value::Array(path.iter().map(|p| Value::String(p.clone())).collect()),
                );
                map
            }
        }
    }
}

/// One namespace of `settings/describe` with its schema (kept raw).
#[derive(Debug, Clone, PartialEq)]
pub struct SettingsSection {
    pub ns: String,
    /// Resolved value: schema defaults, then the composition base, then the
    /// user layer (secrets redacted).
    pub value: Map<String, Value>,
    pub revision: i64,
    /// The settings document accepts writes (false under a read-only profile).
    pub writable: bool,
    /// The raw user layer, when one exists: a field here is user-owned.
    pub user: Option<Map<String, Value>>,
    /// The composition base (profile `cordis.patch.yml`, overlays) with
    /// defaults resolved.
    pub base: Option<Map<String, Value>>,
}

impl SettingsSection {
    pub fn from_view(ns: &str, view: Option<&Value>, writable: bool) -> Self {
        let map = as_map_or_empty(view);
        SettingsSection {
            ns: ns.to_string(),
            value: as_map_or_empty(map.get("value")).clone(),
            revision: as_int(map.get("revision")).unwrap_or(0),
            writable,
            user: map_of(map.get("user")).cloned(),
            base: map_of(map.get("base")).cloned(),
        }
    }
}

/// `settings/describe` (`SettingsDescribeValue`).
#[derive(Debug, Clone, PartialEq)]
pub struct SettingsDescription {
    pub namespaces: Vec<SettingsSection>,
    pub writable: bool,
    pub has_document: bool,
}

impl SettingsDescription {
    pub fn from_json(json: &Value) -> Self {
        let map = as_map_or_empty(Some(json));
        let writable = map.get("writable") != Some(&Value::Bool(false));
        let namespaces = as_list_or_empty(map.get("namespaces"))
            .iter()
            .filter_map(|n| {
                let view = n.as_object()?;
                let ns = as_string(view.get("ns"))?;
                if ns.is_empty() {
                    return None;
                }
                Some(SettingsSection::from_view(ns, Some(n), writable))
            })
            .collect();
        SettingsDescription {
            namespaces,
            writable,
            has_document: map.get("hasDocument") == Some(&Value::Bool(true)),
        }
    }
}

/// One model entry of a provider profile.
#[derive(Debug, Clone, PartialEq)]
pub struct ProviderModelSpec {
    pub id: String,
    pub name: Option<String>,
    pub reasoning_efforts: Vec<String>,
    pub context_window: Option<i64>,
    pub max_tokens: Option<i64>,
    pub input: Vec<String>,
    pub extra: Map<String, Value>,
}

impl ProviderModelSpec {
    pub fn from_json(json: &Value) -> Option<Self> {
        let map = json.as_object()?;
        let id = as_string(map.get("id"))?;
        if id.is_empty() {
            return None;
        }
        Some(ProviderModelSpec {
            id: id.to_string(),
            name: as_string(map.get("name")).map(str::to_string),
            reasoning_efforts: map
                .get("reasoningEfforts")
                .and_then(Value::as_array)
                .map(|list| {
                    list.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default(),
            context_window: as_int(map.get("contextWindow")),
            max_tokens: as_int(map.get("maxTokens")),
            input: map
                .get("input")
                .and_then(Value::as_array)
                .map(|list| {
                    list.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default(),
            extra: map
                .iter()
                .filter(|(k, _)| {
                    !matches!(
                        k.as_str(),
                        "id" | "name" | "reasoningEfforts" | "contextWindow" | "maxTokens" | "input"
                    )
                })
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        })
    }

    pub fn label(&self) -> &str {
        match &self.name {
            Some(name) if !name.trim().is_empty() => name,
            _ => &self.id,
        }
    }

    pub fn to_json(&self) -> Map<String, Value> {
        let mut map = Map::new();
        map.insert("id".into(), Value::String(self.id.clone()));
        if let Some(name) = &self.name {
            map.insert("name".into(), Value::String(name.clone()));
        }
        if !self.reasoning_efforts.is_empty() {
            map.insert(
                "reasoningEfforts".into(),
                Value::Array(self.reasoning_efforts.iter().map(|e| Value::String(e.clone())).collect()),
            );
        }
        if let Some(v) = self.context_window {
            map.insert("contextWindow".into(), Value::Number(v.into()));
        }
        if let Some(v) = self.max_tokens {
            map.insert("maxTokens".into(), Value::Number(v.into()));
        }
        if !self.input.is_empty() {
            map.insert(
                "input".into(),
                Value::Array(self.input.iter().map(|i| Value::String(i.clone())).collect()),
            );
        }
        for (k, v) in &self.extra {
            map.insert(k.clone(), v.clone());
        }
        map
    }
}

/// One `providers.<route>` profile.
#[derive(Debug, Clone, PartialEq)]
pub struct ProviderProfile {
    pub route: String,
    pub display_name: Option<String>,
    pub api: Option<String>,
    pub base_url: Option<String>,
    pub api_key_env: Option<String>,
    pub models: Vec<ProviderModelSpec>,
    pub model_overrides: Map<String, Value>,
    pub headers: std::collections::HashMap<String, String>,
    pub extra: Map<String, Value>,
}

impl ProviderProfile {
    pub fn from_json(route: &str, json: &Value) -> Option<Self> {
        let map = json.as_object()?;
        Some(ProviderProfile {
            route: route.to_string(),
            display_name: as_string(map.get("displayName")).map(str::to_string),
            api: as_string(map.get("api")).map(str::to_string),
            base_url: as_string(map.get("baseURL")).map(str::to_string),
            api_key_env: as_string(map.get("apiKeyEnv")).map(str::to_string),
            models: as_list_or_empty(map.get("models"))
                .iter()
                .filter_map(ProviderModelSpec::from_json)
                .collect(),
            model_overrides: map_of(map.get("modelOverrides")).cloned().unwrap_or_default(),
            headers: map
                .get("headers")
                .and_then(Value::as_object)
                .map(|h| {
                    h.iter()
                        .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                        .collect()
                })
                .unwrap_or_default(),
            extra: map
                .iter()
                .filter(|(k, _)| {
                    !matches!(
                        k.as_str(),
                        "displayName" | "api" | "baseURL" | "apiKeyEnv" | "models" | "modelOverrides" | "headers"
                    )
                })
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        })
    }

    pub fn protocol(&self) -> Option<ProviderApi> {
        self.api.as_deref().and_then(ProviderApi::from_wire)
    }

    pub fn label(&self) -> &str {
        match &self.display_name {
            Some(name) if !name.trim().is_empty() => name,
            _ => &self.route,
        }
    }

    pub fn to_json(&self) -> Map<String, Value> {
        let mut map = Map::new();
        if let Some(name) = &self.display_name {
            map.insert("displayName".into(), Value::String(name.clone()));
        }
        if let Some(api) = &self.api {
            map.insert("api".into(), Value::String(api.clone()));
        }
        if let Some(url) = &self.base_url {
            map.insert("baseURL".into(), Value::String(url.clone()));
        }
        if let Some(env) = &self.api_key_env {
            map.insert("apiKeyEnv".into(), Value::String(env.clone()));
        }
        map.insert(
            "models".into(),
            Value::Array(self.models.iter().map(|m| Value::Object(m.to_json())).collect()),
        );
        if !self.model_overrides.is_empty() {
            map.insert("modelOverrides".into(), Value::Object(self.model_overrides.clone()));
        }
        if !self.headers.is_empty() {
            map.insert(
                "headers".into(),
                Value::Object(
                    self.headers
                        .iter()
                        .map(|(k, v)| (k.clone(), Value::String(v.clone())))
                        .collect(),
                ),
            );
        }
        for (k, v) in &self.extra {
            map.insert(k.clone(), v.clone());
        }
        map
    }
}

/// The pi-ai settings section, with its `providers.<route>` entries.
#[derive(Debug, Clone, PartialEq)]
pub struct ProviderSettings {
    pub section: SettingsSection,
    pub providers: std::collections::HashMap<String, ProviderProfile>,
}

impl ProviderSettings {
    pub fn from_section(section: SettingsSection) -> Self {
        let providers = as_map_or_empty(section.value.get("providers"))
            .iter()
            .filter_map(|(route, json)| ProviderProfile::from_json(route, json).map(|p| (route.clone(), p)))
            .collect();
        ProviderSettings { section, providers }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredModel {
    pub id: String,
    pub name: Option<String>,
}

impl DiscoveredModel {
    pub fn from_json(json: &Value) -> Option<Self> {
        let map = json.as_object()?;
        Some(DiscoveredModel {
            id: as_string(map.get("id"))?.to_string(),
            name: as_string(map.get("name")).map(str::to_string),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigurableProvider {
    pub route: String,
    pub display_name: Option<String>,
    pub has_settings_address: bool,
    pub settings_ns: Option<String>,
    pub diagnostic: Option<String>,
}

impl ConfigurableProvider {
    pub fn from_json(json: &Value) -> Option<Self> {
        let map = json.as_object()?;
        Some(ConfigurableProvider {
            route: as_string(map.get("route"))?.to_string(),
            display_name: as_string(map.get("displayName")).map(str::to_string),
            has_settings_address: map.get("hasSettingsAddress") == Some(&Value::Bool(true)),
            settings_ns: as_string(map.get("settingsNs")).map(str::to_string),
            diagnostic: as_string(map.get("diagnostic")).map(str::to_string),
        })
    }

    pub fn settings_namespace(&self) -> &str {
        if self.has_settings_address {
            self.settings_ns.as_deref().unwrap_or(PI_AI_SETTINGS_NS)
        } else {
            PI_AI_SETTINGS_NS
        }
    }
}

impl DshClient {
    /// `settings/describe`: every configurable entry with its schema and layers.
    pub async fn describe_settings(&self) -> DshResult<SettingsDescription> {
        let value = self.rpc().call("settings/describe", Default::default(), None).await?;
        Ok(SettingsDescription::from_json(value.as_ref().unwrap_or(&Value::Null)))
    }

    /// `settings/mutate` with the namespace's new section.
    pub async fn mutate_settings(
        &self,
        ns: &str,
        ops: &[SettingsOp],
        expected_revision: Option<i64>,
    ) -> DshResult<SettingsSection> {
        let mut args = Map::new();
        args.insert("ns".into(), Value::String(ns.into()));
        args.insert(
            "ops".into(),
            Value::Array(ops.iter().map(|op| Value::Object(op.to_json())).collect()),
        );
        if let Some(revision) = expected_revision {
            args.insert("expectedRevision".into(), Value::Number(revision.into()));
        }
        let result = self.rpc().call("settings/mutate", args, None).await?;
        Ok(SettingsSection::from_view(ns, result.as_ref(), true))
    }

    /// The legacy pi-ai section. Null means its settings namespace is absent.
    pub async fn provider_settings(&self) -> DshResult<Option<ProviderSettings>> {
        let description = self.describe_settings().await?;
        let Some(section) = description
            .namespaces
            .iter()
            .find(|s| s.ns == PI_AI_SETTINGS_NS)
        else {
            return Ok(None);
        };
        Ok(Some(ProviderSettings::from_section(section.clone())))
    }

    /// Writes the whole `profile` at `providers.<route>` (create or replace).
    pub async fn save_provider(
        &self,
        profile: &ProviderProfile,
        expected_revision: Option<i64>,
    ) -> DshResult<ProviderSettings> {
        if !is_provider_route(&profile.route) {
            return Err(dsh_core::error::DshError::Protocol(format!(
                "invalid provider route: {}",
                profile.route
            )));
        }
        let section = self
            .mutate_settings(
                PI_AI_SETTINGS_NS,
                &[SettingsOp::Set {
                    path: vec!["providers".into(), profile.route.clone()],
                    value: Value::Object(profile.to_json()),
                }],
                expected_revision,
            )
            .await?;
        Ok(ProviderSettings::from_section(section))
    }

    /// Sets only the given fields of an existing profile, in one atomic write.
    #[allow(clippy::too_many_arguments)]
    pub async fn update_provider(
        &self,
        route: &str,
        display_name: Option<&str>,
        api: Option<ProviderApi>,
        base_url: Option<&str>,
        api_key_env: Option<&str>,
        models: Option<&[ProviderModelSpec]>,
        headers: Option<&std::collections::HashMap<String, String>>,
        expected_revision: Option<i64>,
    ) -> DshResult<ProviderSettings> {
        if !is_provider_route(route) {
            return Err(dsh_core::error::DshError::Protocol(format!(
                "invalid provider route: {route}"
            )));
        }
        let mut ops = Vec::new();
        if let Some(name) = display_name {
            ops.push(SettingsOp::Set {
                path: vec!["providers".into(), route.into(), "displayName".into()],
                value: Value::String(name.into()),
            });
        }
        if let Some(api) = api {
            ops.push(SettingsOp::Set {
                path: vec!["providers".into(), route.into(), "api".into()],
                value: Value::String(api.wire().into()),
            });
        }
        if let Some(url) = base_url {
            ops.push(SettingsOp::Set {
                path: vec!["providers".into(), route.into(), "baseURL".into()],
                value: Value::String(url.into()),
            });
        }
        if let Some(env) = api_key_env {
            ops.push(SettingsOp::Set {
                path: vec!["providers".into(), route.into(), "apiKeyEnv".into()],
                value: Value::String(env.into()),
            });
        }
        if let Some(models) = models {
            ops.push(SettingsOp::Set {
                path: vec!["providers".into(), route.into(), "models".into()],
                value: Value::Array(models.iter().map(|m| Value::Object(m.to_json())).collect()),
            });
        }
        if let Some(headers) = headers {
            ops.push(SettingsOp::Set {
                path: vec!["providers".into(), route.into(), "headers".into()],
                value: Value::Object(
                    headers
                        .iter()
                        .map(|(k, v)| (k.clone(), Value::String(v.clone())))
                        .collect(),
                ),
            });
        }
        if ops.is_empty() {
            return Err(dsh_core::error::DshError::Protocol("nothing to update".into()));
        }
        let section = self
            .mutate_settings(PI_AI_SETTINGS_NS, &ops, expected_revision)
            .await?;
        Ok(ProviderSettings::from_section(section))
    }

    /// Removes `providers.<route>`; the route unregisters on the next request.
    pub async fn remove_provider(
        &self,
        route: &str,
        expected_revision: Option<i64>,
    ) -> DshResult<ProviderSettings> {
        if !is_provider_route(route) {
            return Err(dsh_core::error::DshError::Protocol(format!(
                "invalid provider route: {route}"
            )));
        }
        let section = self
            .mutate_settings(
                PI_AI_SETTINGS_NS,
                &[SettingsOp::Unset {
                    path: vec!["providers".into(), route.into()],
                }],
                expected_revision,
            )
            .await?;
        Ok(ProviderSettings::from_section(section))
    }

    /// `llm/discoverModels`: the models an endpoint advertises, in its order.
    #[allow(clippy::too_many_arguments)]
    pub async fn discover_models(
        &self,
        settings_ns: &str,
        provider: Option<&str>,
        base_url: Option<&str>,
        api: Option<ProviderApi>,
        api_key: Option<&str>,
        headers: Option<&std::collections::HashMap<String, String>>,
        timeout: Duration,
    ) -> DshResult<Vec<DiscoveredModel>> {
        let method = if headers.is_none() {
            "llm/discoverModels"
        } else {
            "llm/discoverModelsWithHeaders"
        };
        let mut request = Map::new();
        if let Some(provider) = provider {
            request.insert("provider".into(), Value::String(provider.into()));
        }
        if let Some(url) = base_url {
            request.insert("baseURL".into(), Value::String(url.into()));
        }
        if let Some(api) = api {
            request.insert("api".into(), Value::String(api.wire().into()));
        }
        if let Some(key) = api_key {
            request.insert("apiKey".into(), Value::String(key.into()));
        }
        if let Some(headers) = headers {
            request.insert(
                "headers".into(),
                Value::Array(
                    headers
                        .iter()
                        .map(|(name, value)| {
                            json!({"name": name, "value": value})
                        })
                        .collect(),
                ),
            );
        }
        let mut args = Map::new();
        args.insert("settingsNs".into(), Value::String(settings_ns.into()));
        args.insert("request".into(), Value::Object(request));
        let value = self.rpc().call(method, args, Some(timeout)).await?;
        Ok(as_list_or_empty(value.as_ref())
            .iter()
            .filter_map(DiscoveredModel::from_json)
            .collect())
    }

    /// `llm/listConfigurableProviders`: every declared provider, registered
    /// or dormant, with configuration diagnostics.
    pub async fn list_configurable_providers(&self) -> DshResult<Vec<ConfigurableProvider>> {
        let value = self
            .rpc()
            .call("llm/listConfigurableProviders", Default::default(), None)
            .await?;
        Ok(as_list_or_empty(value.as_ref())
            .iter()
            .filter_map(ConfigurableProvider::from_json)
            .collect())
    }
}
