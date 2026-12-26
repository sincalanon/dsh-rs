//! External agent backends (Claude Code, Codex, ...) over the `agentBackends/*`
//! Remote and the `/dsh-go/v1/agent-backends` HTTP surface. Ported from
//! `packages/dsh_client`'s `agent_backends_api.dart` (the HTTP/remote call
//! surface; the WebSocket `AgentChannel` is a separate module).
//!
//! `agentBackends` reads the Host's latest report through HTTP on the local
//! carrier, or through the `agentBackends/call` Remote on a tunnel.

use crate::DshClient;
use base64::Engine as _;
use dsh_core::error::{DshError, DshResult, RemoteError};
use dsh_core::json::{as_bool, as_int, as_list_or_empty, as_map_or_empty, as_string, as_string_list, try_decode_json};
use serde_json::{json, Map, Value};
use std::time::Duration;

pub const AGENT_BACKENDS_PATH: &str = "/dsh-go/v1/agent-backends";
pub const AGENT_BACKENDS_CHANNEL_PATH: &str = "/dsh-go/v1/agent-backends/channel";
pub const AGENT_BACKENDS_CALL_ENDPOINT: &str = "agentBackends/call";
pub const AGENT_BACKENDS_WATCH_ENDPOINT: &str = "agentBackends/watch";
pub const AGENT_BACKENDS_IMAGE_ENDPOINT: &str = "agentBackends/image";

/// A matching CLI found inside a WSL distribution for an external backend.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AgentWslMatch {
    pub distro: String,
    pub executable_path: String,
    pub version: Option<String>,
    pub source: Option<String>,
    /// `running` or `asleep` (cached from an earlier scan without waking the distro).
    pub state: String,
}

impl AgentWslMatch {
    pub fn from_json(json: &Value) -> Option<Self> {
        let map = json.as_object()?;
        let distro = as_string(map.get("distro")).filter(|s| !s.is_empty())?;
        Some(AgentWslMatch {
            distro: distro.to_string(),
            executable_path: as_string(map.get("executablePath")).unwrap_or("").to_string(),
            version: non_empty(map.get("version")),
            source: non_empty(map.get("source")),
            state: non_empty(map.get("state")).unwrap_or_else(|| "running".into()),
        })
    }

    pub fn is_running(&self) -> bool {
        self.state == "running"
    }

    pub fn is_asleep(&self) -> bool {
        self.state == "asleep"
    }

    pub fn to_json(&self) -> Map<String, Value> {
        let mut map = Map::new();
        map.insert("distro".into(), Value::String(self.distro.clone()));
        map.insert("executablePath".into(), Value::String(self.executable_path.clone()));
        if let Some(version) = &self.version {
            map.insert("version".into(), Value::String(version.clone()));
        }
        if let Some(source) = &self.source {
            map.insert("source".into(), Value::String(source.clone()));
        }
        map.insert("state".into(), Value::String(self.state.clone()));
        map
    }
}

/// One CLI binary discovered inside a WSL distribution.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AgentWslCli {
    pub backend_id: String,
    pub command: String,
    pub executable_path: String,
    pub version: Option<String>,
    pub source: Option<String>,
}

impl AgentWslCli {
    pub fn from_json(json: &Value) -> Option<Self> {
        let map = json.as_object()?;
        Some(AgentWslCli {
            backend_id: as_string(map.get("backendId")).unwrap_or("").to_string(),
            command: as_string(map.get("command")).unwrap_or("").to_string(),
            executable_path: as_string(map.get("executablePath")).unwrap_or("").to_string(),
            version: non_empty(map.get("version")),
            source: non_empty(map.get("source")),
        })
    }
}

/// One WSL distribution as reported by the Host.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AgentWslDistro {
    pub name: String,
    /// `running` or `asleep`.
    pub state: String,
    /// When `clis` were last probed inside this distro; `None` when never probed.
    pub probed_at_ms: Option<i64>,
    pub clis: Vec<AgentWslCli>,
}

impl AgentWslDistro {
    pub fn from_json(json: &Value) -> Option<Self> {
        let map = json.as_object()?;
        let name = as_string(map.get("name"))?;
        Some(AgentWslDistro {
            name: name.to_string(),
            state: non_empty(map.get("state")).unwrap_or_else(|| "asleep".into()),
            probed_at_ms: as_int(map.get("probedAt")),
            clis: as_list_or_empty(map.get("clis"))
                .iter()
                .filter_map(|row| {
                    let row_map = row.as_object()?;
                    if as_string(row_map.get("backendId")).is_none_or(|s| s.is_empty()) {
                        return None;
                    }
                    AgentWslCli::from_json(row)
                })
                .collect(),
        })
    }

    pub fn is_running(&self) -> bool {
        self.state == "running"
    }

    pub fn is_asleep(&self) -> bool {
        self.state == "asleep"
    }
}

/// Host-level WSL CLI discovery summary (Windows Hosts only; `None` on older Hosts).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AgentWslSnapshot {
    pub available: bool,
    pub enabled: bool,
    pub distros: Vec<AgentWslDistro>,
}

impl AgentWslSnapshot {
    pub fn from_json(json: Option<&Value>) -> Option<Self> {
        let map = json.and_then(|v| v.as_object())?;
        Some(AgentWslSnapshot {
            available: as_bool(map.get("available")).unwrap_or(false),
            enabled: as_bool(map.get("enabled")).unwrap_or(true),
            distros: as_list_or_empty(map.get("distros"))
                .iter()
                .filter_map(AgentWslDistro::from_json)
                .collect(),
        })
    }

    pub fn has_running_distros(&self) -> bool {
        self.distros.iter().any(|d| d.is_running())
    }

    pub fn has_clis(&self) -> bool {
        self.distros.iter().any(|d| !d.clis.is_empty())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentApiKey {
    pub id: String,
    pub name: String,
    pub key_tail: Option<String>,
}

impl AgentApiKey {
    pub fn from_json(json: &Value) -> Option<Self> {
        let map = json.as_object()?;
        Some(AgentApiKey {
            id: as_string(map.get("id"))?.to_string(),
            name: as_string(map.get("name")).unwrap_or("").to_string(),
            key_tail: as_string(map.get("keyTail")).map(str::to_string),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AgentActiveChannelSummary {
    pub id: String,
    pub name: String,
    pub transport: String,
    pub protocol: Option<String>,
    pub host: Option<String>,
}

impl AgentActiveChannelSummary {
    pub fn from_json(json: &Value) -> Option<Self> {
        let map = json.as_object()?;
        Some(AgentActiveChannelSummary {
            id: as_string(map.get("id")).unwrap_or("").to_string(),
            name: as_string(map.get("name")).unwrap_or("").to_string(),
            transport: as_string(map.get("transport")).unwrap_or("").to_string(),
            protocol: as_string(map.get("protocol")).map(str::to_string),
            host: as_string(map.get("host")).map(str::to_string),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentBackendInfo {
    /// `claude`, `codex`, `acp:<agent>`.
    pub id: String,
    pub label: String,
    /// Reached through the generic ACP client rather than a native adapter.
    pub acp: bool,
    pub installed: bool,
    /// `ok` / `missing` / `unknown`, when detection could tell.
    pub auth: Option<String>,
    pub version: Option<String>,
    /// How to install or sign in, in the language the list was asked in.
    pub hint: Option<String>,
    /// Installed, but older than the adapter supports.
    pub stale: bool,
    /// A missing sign-in can be done after the session opens.
    pub login_in_session: bool,
    /// The Host can install the missing component itself (the Claude SDK).
    pub install_version: Option<String>,
    pub resumable: bool,
    /// The API key new sessions run on instead of the account sign-in.
    pub api_key: Option<AgentApiKey>,
    /// The model channel new sessions run on instead of the account sign-in.
    pub active_channel: Option<AgentActiveChannelSummary>,
    /// Independent local official OAuth state (`ok`, `missing` or `unknown`).
    pub oauth: Option<String>,
    /// Explicit Host probe state: `ready`, `needs-component`, `broken`,
    /// `not-installed` or `checking`.
    pub status: Option<String>,
    /// Resolved executable path found on the Host, when known.
    pub executable_path: Option<String>,
    /// Discovery source tag (`override`, `npm`, `bun`, `fnm`, `local-bin`, `path`, …).
    pub source: Option<String>,
    /// Found via fallback scan outside the user's normal terminal PATH.
    pub off_path: bool,
    /// Actionable diagnostic detail when probing or running the CLI failed.
    pub diagnostic: Option<String>,
    /// User-configured CLI path override saved on the Host for this built-in backend.
    pub override_path: Option<String>,
    cli_found: Option<bool>,
    /// Matching CLI installations observed in WSL distributions (Windows Hosts only).
    pub wsl_matches: Vec<AgentWslMatch>,
}

impl AgentBackendInfo {
    pub fn from_json(json: &Value) -> Option<Self> {
        let map = as_map_or_empty(Some(json));
        let id = as_string(map.get("id")).filter(|s| !s.is_empty())?;
        Some(AgentBackendInfo {
            id: id.to_string(),
            label: as_string(map.get("label")).unwrap_or(id).to_string(),
            acp: map.get("kind").and_then(Value::as_str) == Some("acp"),
            installed: as_bool(map.get("installed")).unwrap_or(false),
            auth: as_string(map.get("auth")).map(str::to_string),
            version: as_string(map.get("version")).map(str::to_string),
            hint: as_string(map.get("hint")).map(str::to_string),
            stale: as_bool(map.get("stale")).unwrap_or(false),
            login_in_session: as_bool(map.get("loginInSession")).unwrap_or(false),
            install_version: map
                .get("install")
                .and_then(|v| v.as_object())
                .and_then(|m| as_string(m.get("version")))
                .map(str::to_string),
            resumable: as_bool(map.get("resumable")).unwrap_or(false),
            api_key: map.get("apiKey").and_then(AgentApiKey::from_json),
            active_channel: map
                .get("activeChannel")
                .and_then(AgentActiveChannelSummary::from_json),
            oauth: as_string(map.get("oauth")).map(str::to_string),
            status: non_empty(map.get("status")),
            executable_path: non_empty(map.get("executablePath")),
            source: non_empty(map.get("source")),
            off_path: as_bool(map.get("offPath")).unwrap_or(false),
            diagnostic: non_empty(map.get("diagnostic")),
            override_path: non_empty(map.get("overridePath")),
            cli_found: as_bool(map.get("cliFound")),
            wsl_matches: as_list_or_empty(map.get("wslMatches"))
                .iter()
                .filter_map(AgentWslMatch::from_json)
                .collect(),
        })
    }

    /// Whether a local CLI binary was found on disk (even if an auxiliary
    /// SDK is missing or probe failed).
    pub fn cli_found(&self) -> bool {
        self.cli_found.unwrap_or(
            self.installed
                || self.executable_path.as_ref().is_some_and(|p| !p.is_empty())
                || self.status.as_deref() == Some("needs-component")
                || self.status.as_deref() == Some("broken")
                || (self.install_version.is_some()
                    && self.version.as_ref().is_some_and(|v| !v.is_empty())),
        )
    }

    /// Effective 5-state classification, compatible with older Hosts that
    /// omit `status`.
    pub fn effective_status(&self) -> &'static str {
        if let Some(status) = &self.status {
            if !status.is_empty() {
                return match status.as_str() {
                    "ready" => "ready",
                    "needs-component" => "needs-component",
                    "broken" => "broken",
                    "checking" => "checking",
                    "not-installed" => "not-installed",
                    _ => "not-installed",
                };
            }
        }
        if self.installed {
            "ready"
        } else if self.install_version.is_some() && self.cli_found() {
            "needs-component"
        } else {
            "not-installed"
        }
    }

    pub fn is_ready(&self) -> bool {
        self.effective_status() == "ready"
    }

    pub fn is_needs_component(&self) -> bool {
        self.effective_status() == "needs-component"
    }

    pub fn is_broken(&self) -> bool {
        self.effective_status() == "broken"
    }

    pub fn is_checking(&self) -> bool {
        self.effective_status() == "checking"
    }

    pub fn is_not_installed(&self) -> bool {
        self.effective_status() == "not-installed"
    }

    pub fn has_wsl_matches(&self) -> bool {
        !self.wsl_matches.is_empty()
    }

    pub fn sign_in_missing(&self) -> bool {
        self.auth.as_deref() == Some("missing")
            && self.api_key.is_none()
            && self.active_channel.is_none()
    }
}

fn non_empty(value: Option<&Value>) -> Option<String> {
    as_string(value).filter(|s| !s.is_empty()).map(str::to_string)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentHostSettings {
    pub idle_minutes: i64,
    pub max_live: i64,
    pub phone: bool,
    pub scan_wsl: Option<bool>,
}

impl AgentHostSettings {
    pub fn from_json(json: &Value) -> Option<Self> {
        let map = json.as_object()?;
        Some(AgentHostSettings {
            idle_minutes: as_int(map.get("idleMinutes")).unwrap_or(0),
            max_live: as_int(map.get("maxLive")).unwrap_or(0),
            phone: map.get("phone") == Some(&Value::Bool(true)),
            scan_wsl: map.get("scanWsl").and_then(Value::as_bool),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentSessionSummary {
    pub id: String,
    pub title: String,
    pub cwd: String,
    pub updated_at_ms: Option<i64>,
    pub model: Option<String>,
}

impl AgentSessionSummary {
    pub fn from_json(json: &Value) -> Option<Self> {
        let map = json.as_object()?;
        Some(AgentSessionSummary {
            id: as_string(map.get("id"))?.to_string(),
            title: as_string(map.get("title")).unwrap_or("").to_string(),
            cwd: as_string(map.get("cwd")).unwrap_or("").to_string(),
            updated_at_ms: as_int(map.get("updatedAt")).filter(|n| *n > 0),
            model: as_string(map.get("model")).map(str::to_string),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentBackendsSnapshot {
    pub backends: Vec<AgentBackendInfo>,
    pub live: Vec<Value>,
    pub wsl: Option<Value>,
}

impl AgentBackendsSnapshot {
    pub fn from_json(json: &Value) -> Option<Self> {
        let map = json.as_object()?;
        Some(AgentBackendsSnapshot {
            backends: as_list_or_empty(map.get("backends"))
                .iter()
                .filter_map(AgentBackendInfo::from_json)
                .collect(),
            live: as_list_or_empty(map.get("live")).to_vec(),
            wsl: map.get("wsl").cloned(),
        })
    }
}

/// Result of setting or clearing a built-in backend's custom CLI path override.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentBackendPathResult {
    pub backend: String,
    pub override_path: Option<String>,
    /// Fresh detection row returned immediately by the Host for `backend`.
    pub item: Option<AgentBackendInfo>,
}

impl AgentBackendPathResult {
    pub fn from_json(json: &Value) -> Option<Self> {
        let map = json.as_object()?;
        let item = map
            .get("item")
            .filter(|v| v.as_object().is_some_and(|item| as_string(item.get("id")).is_some_and(|s| !s.is_empty())))
            .and_then(AgentBackendInfo::from_json);
        Some(AgentBackendPathResult {
            backend: as_string(map.get("backend")).unwrap_or("").to_string(),
            override_path: non_empty(map.get("overridePath")),
            item,
        })
    }
}

impl DshClient {
    /// Local routing capability. A remote Host plugin may still refuse the
    /// formal endpoints until its allowlist is upgraded.
    pub fn can_reach_agent_backends(&self) -> bool {
        self.http_carrier().is_some()
            || (self.supports_endpoint(AGENT_BACKENDS_CALL_ENDPOINT)
                && self.supports_endpoint(AGENT_BACKENDS_WATCH_ENDPOINT))
    }

    /// `agentBackends` reads the Host's latest report through HTTP on the
    /// local carrier, or through the `agentBackends/call` Remote on a tunnel.
    pub async fn agent_backends(
        &self,
        lang: &str,
        refresh: bool,
        only: Option<&[String]>,
        mode: Option<&str>,
        wsl: Option<bool>,
    ) -> DshResult<AgentBackendsSnapshot> {
        if let Some(carrier) = self.http_carrier() {
            let mut query: Vec<(&str, String)> = vec![("lang", lang.into())];
            if refresh {
                query.push(("refresh", "1".into()));
            }
            if let Some(only) = only {
                query.push(("only", serde_json::to_string(only).unwrap()));
            }
            if let Some(mode) = mode.filter(|m| !m.is_empty()) {
                query.push(("mode", mode.into()));
            }
            if let Some(wsl) = wsl {
                query.push(("wsl", if wsl { "1".into() } else { "0".into() }));
            }
            let query_refs: Vec<(&str, &str)> =
                query.iter().map(|(k, v)| (&**k, &**v)).collect::<Vec<(&str, &str)>>();
            let response = carrier
                .connection()
                .get_with_query(
                    AGENT_BACKENDS_PATH,
                    &query_refs,
                    Some(Duration::from_secs(45)),
                )
                .await?;
            let json = agent_json(AGENT_BACKENDS_PATH, &response)?;
            return AgentBackendsSnapshot::from_json(&json)
                .ok_or_else(|| DshError::Protocol("agent-backends: invalid snapshot".into()));
        }
        let mut request = Map::new();
        request.insert("op".into(), Value::String("list".into()));
        request.insert("lang".into(), Value::String(lang.into()));
        request.insert("refresh".into(), Value::Bool(refresh));
        if let Some(only) = only {
            request.insert(
                "only".into(),
                Value::Array(only.iter().map(|s| Value::String(s.clone())).collect()),
            );
        }
        if let Some(mode) = mode.filter(|m| !m.is_empty()) {
            request.insert("mode".into(), Value::String(mode.into()));
        }
        if let Some(wsl) = wsl {
            request.insert("wsl".into(), Value::Bool(wsl));
        }
        let value = self.agent_remote_call(request, Duration::from_secs(45)).await?;
        AgentBackendsSnapshot::from_json(&value)
            .ok_or_else(|| DshError::Protocol("agent-backends: invalid snapshot".into()))
    }

    /// Sets or clears (`path` `None`/empty) a custom CLI path override for
    /// `backend_id`.
    pub async fn set_agent_backend_path(
        &self,
        backend_id: &str,
        path: Option<&str>,
    ) -> DshResult<AgentBackendPathResult> {
        let value = self
            .agent_remote_call(
                json!({
                    "op": "backend-path-set",
                    "backend": backend_id,
                    "path": path,
                })
                .as_object()
                .unwrap()
                .clone(),
                Duration::from_secs(30),
            )
            .await?;
        AgentBackendPathResult::from_json(&value)
            .ok_or_else(|| DshError::Protocol("agent-backends: invalid path result".into()))
    }

    /// Persists whether the Host scans WSL distributions for Agent CLIs.
    pub async fn set_agent_host_scan_wsl(&self, enabled: bool) -> DshResult<AgentHostSettings> {
        let value = self
            .agent_remote_call(
                json!({"op": "settings", "scanWsl": enabled})
                    .as_object()
                    .unwrap()
                    .clone(),
                Duration::from_secs(30),
            )
            .await?;
        AgentHostSettings::from_json(&value)
            .ok_or_else(|| DshError::Protocol("agent-backends: invalid settings".into()))
    }

    pub async fn agent_backend_sessions(
        &self,
        backend: &str,
        cwd: Option<&str>,
        lang: &str,
    ) -> DshResult<Vec<AgentSessionSummary>> {
        if let Some(carrier) = self.http_carrier() {
            let mut query: Vec<(&str, String)> = vec![("backend", backend.into()), ("lang", lang.into())];
            if let Some(cwd) = cwd {
                query.push(("cwd", cwd.into()));
            }
            let query_refs: Vec<(&str, &str)> =
                query.iter().map(|(k, v)| (&**k, &**v)).collect::<Vec<(&str, &str)>>();
            let path = format!("{AGENT_BACKENDS_PATH}/sessions");
            let response = carrier
                .connection()
                .get_with_query(&path, &query_refs, Some(Duration::from_secs(45)))
                .await?;
            let json = agent_json(&path, &response)?;
            return Ok(as_list_or_empty(json.as_object().and_then(|m| m.get("sessions")))
                .iter()
                .filter_map(AgentSessionSummary::from_json)
                .collect());
        }
        let mut request = Map::new();
        request.insert("op".into(), Value::String("sessions".into()));
        request.insert("backend".into(), Value::String(backend.into()));
        if let Some(cwd) = cwd {
            request.insert("cwd".into(), Value::String(cwd.into()));
        }
        request.insert("lang".into(), Value::String(lang.into()));
        let value = self
            .agent_remote_call(request, Duration::from_secs(45))
            .await?;
        Ok(as_list_or_empty(value.as_object().and_then(|m| m.get("sessions")))
            .iter()
            .filter_map(AgentSessionSummary::from_json)
            .collect())
    }

    /// An image an agent event carries (see `AgentImage`).
    pub async fn agent_image(&self, key: &str, id: &str) -> DshResult<Vec<u8>> {
        if let Some(carrier) = self.http_carrier() {
            let response = carrier
                .connection()
                .get_with_query(
                    &format!("{AGENT_BACKENDS_PATH}/image"),
                    &[("key", key), ("id", id)],
                    Some(Duration::from_secs(60)),
                )
                .await?;
            if response.status_code != 200 {
                return Err(DshError::Remote(RemoteError {
                    code: "agent-backends/image".into(),
                    message: format!("image {id} answered {}", response.status_code),
                    details: Default::default(),
                }));
            }
            return Ok(response.body);
        }
        const MAX_BYTES: usize = 25 * 1024 * 1024;
        let result = self
            .rpc()
            .call(
                AGENT_BACKENDS_IMAGE_ENDPOINT,
                json!({"request": {"key": key, "id": id}})
                    .as_object()
                    .unwrap()
                    .clone(),
                Some(Duration::from_secs(60)),
            )
            .await?;
        let Some(encoded) = result
            .as_ref()
            .and_then(|v| v.as_object())
            .and_then(|m| as_string(m.get("base64")))
        else {
            return Err(DshError::Protocol("agent image returned no base64 data".into()));
        };
        if encoded.len() > MAX_BYTES.div_ceil(3) * 4 {
            return Err(DshError::Protocol("agent image exceeds its encoded byte budget".into()));
        }
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map_err(|_| DshError::Protocol("agent image contains invalid base64".into()))?;
        if bytes.len() > MAX_BYTES {
            return Err(DshError::Protocol("agent image exceeds its byte budget".into()));
        }
        Ok(bytes)
    }

    async fn agent_remote_call(
        &self,
        request: Map<String, Value>,
        timeout: Duration,
    ) -> DshResult<Value> {
        if !self.supports_endpoint(AGENT_BACKENDS_CALL_ENDPOINT) {
            return Err(DshError::Remote(RemoteError {
                code: "agent-backends/unsupported".into(),
                message: "This connection cannot reach agent backends".into(),
                details: Default::default(),
            }));
        }
        let value = match self
            .rpc()
            .call(
                AGENT_BACKENDS_CALL_ENDPOINT,
                json!({"request": Value::Object(request)})
                    .as_object()
                    .unwrap()
                    .clone(),
                Some(timeout),
            )
            .await
        {
            Ok(value) => value,
            Err(DshError::Remote(e))
                if e.code == "METHOD_NOT_ALLOWED" || e.code == "gateway/invocation-unavailable" =>
            {
                return Err(DshError::Remote(RemoteError {
                    code: "agent-backends/unsupported".into(),
                    message: e.message,
                    details: Default::default(),
                }));
            }
            Err(e) => return Err(e),
        };
        let Some(reply) = value.as_ref().and_then(|v| v.as_object()) else {
            return Err(DshError::Protocol("agent-backends: invalid reply".into()));
        };
        if reply.get("ok") == Some(&Value::Bool(true)) {
            return Ok(reply.get("result").cloned().unwrap_or(Value::Null));
        }
        let error = as_map_or_empty(reply.get("error"));
        Err(DshError::Remote(RemoteError {
            code: format!(
                "agent-backends/{}",
                as_string(error.get("code")).unwrap_or("failed")
            ),
            message: as_string(error.get("message")).unwrap_or("").to_string(),
            details: Default::default(),
        }))
    }
}

fn agent_json(path: &str, response: &dsh_core::connection::DshHttpResponse) -> DshResult<Value> {
    let json = try_decode_json(&response.text());
    if response.status_code == 200 && json.as_ref().is_some_and(Value::is_object) {
        return Ok(json.unwrap());
    }
    let error = json
        .as_ref()
        .and_then(|v| v.as_object())
        .and_then(|m| m.get("error"))
        .and_then(|v| v.as_object());
    if response.status_code == 404 && error.is_none() {
        return Err(DshError::Remote(RemoteError {
            code: "agent-backends/unsupported".into(),
            message: "This Host has no agent backends".into(),
            details: Default::default(),
        }));
    }
    Err(DshError::Remote(RemoteError {
        code: format!(
            "agent-backends/{}",
            error
                .and_then(|e| as_string(e.get("code")))
                .unwrap_or(&format!("http-{}", response.status_code))
        ),
        message: error
            .and_then(|e| as_string(e.get("message")))
            .map(str::to_string)
            .unwrap_or_else(|| format!("{path} answered {}", response.status_code)),
        details: Default::default(),
    }))
}

#[derive(Debug, Clone, PartialEq)]
pub struct AgentSessionCost {
    pub amount: f64,
    pub currency: String,
    pub source: String,
}

impl AgentSessionCost {
    pub fn from_json(json: Option<&Value>) -> Option<Self> {
        let map = json.and_then(|v| v.as_object())?;
        Some(AgentSessionCost {
            amount: map.get("amount").and_then(Value::as_f64).unwrap_or(0.0),
            currency: as_string(map.get("currency")).unwrap_or("").to_string(),
            source: as_string(map.get("source")).unwrap_or("").to_string(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentTurnTarget {
    pub instance_id: String,
    pub turn_token: i64,
}

fn turn_of(map: &Map<String, Value>) -> Option<AgentTurnTarget> {
    let instance_id = as_string(map.get("instanceId"))?;
    let token = map
        .get("activeTurn")
        .and_then(|v| v.as_object())
        .and_then(|t| as_int(t.get("turnToken")))?;
    Some(AgentTurnTarget {
        instance_id: instance_id.to_string(),
        turn_token: token,
    })
}

/// A session running on the Host.
#[derive(Debug, Clone, PartialEq)]
pub struct AgentLiveSession {
    /// `<backendId>/<sessionId>`: the handle the channel addresses it by.
    pub key: String,
    pub backend_id: String,
    pub session_id: String,
    pub cwd: String,
    /// `idle` / `running` / `requires-action` / `disposed`.
    pub status: String,
    pub model: Option<String>,
    pub title: Option<String>,
    /// The turn running when this was read.
    pub turn: Option<AgentTurnTarget>,
    /// `None` when the Host has no report.
    pub cost: Option<AgentSessionCost>,
    pub started_at_ms: Option<i64>,
    pub last_active_ms: Option<i64>,
    pub clients: Option<i64>,
}

impl AgentLiveSession {
    pub fn from_json(json: &Value) -> Option<Self> {
        let map = json.as_object()?;
        Some(AgentLiveSession {
            key: as_string(map.get("key")).unwrap_or("").to_string(),
            backend_id: as_string(map.get("backendId")).unwrap_or("").to_string(),
            session_id: as_string(map.get("sessionId")).unwrap_or("").to_string(),
            cwd: as_string(map.get("cwd")).unwrap_or("").to_string(),
            status: as_string(map.get("status")).unwrap_or("idle").to_string(),
            model: as_string(map.get("model")).map(str::to_string),
            title: as_string(map.get("title")).map(str::to_string),
            turn: turn_of(map),
            cost: AgentSessionCost::from_json(map.get("cost")),
            started_at_ms: as_int(map.get("startedAt")).filter(|n| *n > 0),
            last_active_ms: as_int(map.get("lastActive")).filter(|n| *n > 0),
            clients: as_int(map.get("clients")),
        })
    }
}

/// Capabilities of one attached session. Kept as the raw JSON plus typed
/// accessors for the flags the UI needs.
#[derive(Debug, Clone, PartialEq)]
pub struct AgentSessionCapabilities {
    pub raw: Map<String, Value>,
}

impl AgentSessionCapabilities {
    pub fn from_json(json: Option<&Value>) -> Self {
        AgentSessionCapabilities {
            raw: json
                .and_then(|v| v.as_object())
                .cloned()
                .unwrap_or_default(),
        }
    }

    fn flag(&self, key: &str) -> bool {
        self.raw.get(key) == Some(&Value::Bool(true))
    }

    pub fn permissions(&self) -> bool {
        self.flag("permissions")
    }
    pub fn questions(&self) -> bool {
        self.flag("questions")
    }
    pub fn synthetic_bypass(&self) -> bool {
        self.flag("syntheticBypass")
    }
    pub fn compact(&self) -> bool {
        self.flag("compact")
    }
    pub fn init(&self) -> bool {
        self.flag("init")
    }
    pub fn context(&self) -> bool {
        self.flag("context")
    }
    pub fn tasks(&self) -> bool {
        self.flag("tasks")
    }
    pub fn account(&self) -> bool {
        self.flag("account")
    }
    pub fn login(&self) -> bool {
        self.flag("login")
    }
    pub fn queues(&self) -> bool {
        self.flag("queues")
    }
    pub fn goals(&self) -> bool {
        self.flag("goals")
    }
    pub fn subagents(&self) -> bool {
        self.flag("subagents")
    }
    pub fn subagent_history(&self) -> bool {
        self.flag("subagentHistory")
    }
    pub fn mcp_reconnect(&self) -> bool {
        self.flag("mcpReconnect")
    }
    pub fn mcp_toggle(&self) -> bool {
        self.flag("mcpToggle")
    }
    pub fn rename(&self) -> bool {
        self.flag("rename")
    }
    pub fn fork(&self) -> bool {
        self.flag("fork")
    }
    pub fn rewind(&self) -> bool {
        self.flag("rewind")
    }

    pub fn model(&self) -> Option<&str> {
        as_string(self.raw.get("model"))
    }

    pub fn models(&self) -> Vec<AgentOption> {
        self.raw
            .get("models")
            .and_then(|v| v.as_array())
            .map(|list| list.iter().filter_map(AgentOption::from_json).collect())
            .unwrap_or_default()
    }

    pub fn mode(&self) -> Option<&str> {
        as_string(self.raw.get("mode"))
    }

    pub fn modes(&self) -> Vec<AgentOption> {
        self.raw
            .get("modes")
            .and_then(|v| v.as_array())
            .map(|list| list.iter().filter_map(AgentOption::from_json).collect())
            .unwrap_or_default()
    }

    pub fn effort(&self) -> Option<&str> {
        as_string(self.raw.get("effort"))
    }

    pub fn efforts(&self) -> Vec<AgentOption> {
        self.raw
            .get("efforts")
            .and_then(|v| v.as_array())
            .map(|list| list.iter().filter_map(AgentOption::from_json).collect())
            .unwrap_or_default()
    }

    pub fn commands(&self) -> Vec<AgentCommand> {
        self.raw
            .get("commands")
            .and_then(|v| v.as_array())
            .map(|list| list.iter().filter_map(AgentCommand::from_json).collect())
            .unwrap_or_default()
    }

    pub fn with_synthetic_bypass(mut self, bypass: bool) -> Self {
        if bypass {
            self.raw.insert("syntheticBypass".into(), Value::Bool(true));
        }
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentOption {
    pub id: String,
    pub label: String,
    pub description: Option<String>,
}

impl AgentOption {
    pub fn from_json(json: &Value) -> Option<Self> {
        let map = json.as_object()?;
        Some(AgentOption {
            id: as_string(map.get("id"))?.to_string(),
            label: as_string(map.get("label")).unwrap_or("").to_string(),
            description: as_string(map.get("description")).map(str::to_string),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentCommand {
    pub name: String,
    pub description: Option<String>,
    pub argument_hint: Option<String>,
}

impl AgentCommand {
    pub fn from_json(json: &Value) -> Option<Self> {
        let map = json.as_object()?;
        Some(AgentCommand {
            name: as_string(map.get("name"))?.to_string(),
            description: as_string(map.get("description")).map(str::to_string),
            argument_hint: as_string(map.get("argumentHint")).map(str::to_string),
        })
    }
}

/// An attached session: its identity, capabilities and the log so far.
#[derive(Debug, Clone, PartialEq)]
pub struct AgentAttachment {
    pub session: AgentLiveSession,
    pub capabilities: AgentSessionCapabilities,
    /// The session's settled log plus whatever is still streaming, in order.
    pub events: Vec<Map<String, Value>>,
}

impl AgentAttachment {
    pub fn from_json(json: &Value) -> Option<Self> {
        let map = json.as_object()?;
        let mut caps = AgentSessionCapabilities::from_json(map.get("capabilities"));
        if map.get("syntheticBypass") == Some(&Value::Bool(true)) && !caps.synthetic_bypass() {
            caps = caps.with_synthetic_bypass(true);
        }
        Some(AgentAttachment {
            session: AgentLiveSession::from_json(json)?,
            capabilities: caps,
            events: as_list_or_empty(map.get("events"))
                .iter()
                .filter_map(|v| v.as_object().cloned())
                .collect(),
        })
    }
}

/// A saved session's recent history as the Host's disk has it, read without
/// starting its agent.
#[derive(Debug, Clone, PartialEq)]
pub struct AgentSessionPreview {
    pub events: Vec<Map<String, Value>>,
    /// The session has older history the preview left out.
    pub has_earlier: bool,
}

impl AgentSessionPreview {
    pub fn from_json(json: &Value) -> Option<Self> {
        let map = json.as_object()?;
        Some(AgentSessionPreview {
            events: as_list_or_empty(map.get("events"))
                .iter()
                .filter_map(|v| v.as_object().cloned())
                .collect(),
            has_earlier: map.get("hasEarlier") == Some(&Value::Bool(true)),
        })
    }
}

/// How a submission went. `dropped`: the backend is sure it never ran it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentSubmitReceipt {
    pub accepted: bool,
    pub reason: Option<String>,
    pub dropped: bool,
}

impl AgentSubmitReceipt {
    pub fn from_json(json: &Value) -> Option<Self> {
        let map = json.as_object()?;
        Some(AgentSubmitReceipt {
            accepted: map.get("accepted") == Some(&Value::Bool(true)),
            reason: as_string(map.get("reason")).map(str::to_string),
            dropped: map.get("dropped") == Some(&Value::Bool(true)),
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum AgentChannelPush {
    Events {
        key: String,
        events: Vec<Map<String, Value>>,
        turn: Option<AgentTurnTarget>,
        cost: Option<AgentSessionCost>,
    },
    Closed {
        key: String,
        reason: String,
    },
    Down,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentInstallProgress {
    pub request_id: Option<String>,
    pub job_id: String,
    pub argv: Vec<String>,
    pub stream: String,
    pub text: String,
    pub exit_code: Option<i64>,
    pub finished: bool,
}

impl AgentInstallProgress {
    pub fn from_json(json: &Value) -> Option<Self> {
        let map = json.as_object()?;
        Some(AgentInstallProgress {
            request_id: as_string(map.get("requestId")).map(str::to_string),
            job_id: as_string(map.get("jobId")).unwrap_or("").to_string(),
            argv: as_string_list(map.get("argv")),
            stream: as_string(map.get("stream")).unwrap_or("stdout").to_string(),
            text: as_string(map.get("text")).unwrap_or("").to_string(),
            exit_code: as_int(map.get("exitCode")),
            finished: map.contains_key("exitCode"),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentInstallResult {
    pub ok: bool,
    pub tail: Vec<String>,
}

impl AgentInstallResult {
    pub fn from_json(json: &Value) -> Option<Self> {
        let map = json.as_object()?;
        Some(AgentInstallResult {
            ok: map.get("ok") == Some(&Value::Bool(true)),
            tail: as_string_list(map.get("tail")),
        })
    }
}

/// What a session leaves for another agent: facts kept in its log, never a
/// generated summary. Empty lists where the log had nothing of that kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentHandoff {
    pub goal: Option<String>,
    pub user_messages: Vec<String>,
    pub completed: Vec<String>,
    pub todo: Vec<String>,
    pub changed_files: Vec<String>,
    pub checks: Vec<AgentCheck>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentCheck {
    pub title: String,
    pub exit_code: Option<i64>,
    pub failed: bool,
}

impl AgentHandoff {
    pub fn from_json(json: &Value) -> Option<Self> {
        let map = json.as_object()?;
        let rows = |name: &str| -> Vec<Map<String, Value>> {
            as_list_or_empty(map.get(name))
                .iter()
                .filter_map(|v| v.as_object().cloned())
                .collect()
        };
        let texts = |name: &str, field: &str| -> Vec<String> {
            rows(name)
                .iter()
                .filter_map(|row| as_string(row.get(field)))
                .filter(|t| !t.trim().is_empty())
                .map(str::to_string)
                .collect()
        };
        let goal = rows("goals")
            .iter()
            .filter_map(|g| as_string(g.get("objective")))
            .next()
            .map(str::to_string);
        let changed_files: Vec<String> = rows("files")
            .iter()
            .filter(|f| !matches!(f.get("kind").and_then(Value::as_str), Some("read") | Some("search")))
            .filter_map(|f| as_string(f.get("path")))
            .map(str::to_string)
            .collect();
        let checks = rows("verifications")
            .iter()
            .filter_map(|check| {
                let title = as_string(check.get("title"))?;
                if title.is_empty() {
                    return None;
                }
                Some(AgentCheck {
                    title: title.to_string(),
                    exit_code: as_int(check.get("exitCode")),
                    failed: check.get("isError") == Some(&Value::Bool(true)),
                })
            })
            .collect();
        Some(AgentHandoff {
            goal,
            user_messages: texts("userMessages", "text"),
            completed: texts("completed", "text"),
            todo: texts("todo", "text"),
            changed_files,
            checks,
        })
    }
}

/// One image a submission carries (already within the session's limits).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentInputImage {
    pub media_type: String,
    pub data_base64: String,
}

impl AgentInputImage {
    pub fn to_json(&self) -> Map<String, Value> {
        let mut map = Map::new();
        map.insert("mediaType".into(), Value::String(self.media_type.clone()));
        map.insert("data".into(), Value::String(self.data_base64.clone()));
        map
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct AgentContextUsage {
    pub used: i64,
    pub max: Option<i64>,
    pub categories: Vec<TokenBucket>,
    pub sections: Vec<TokenBucket>,
    pub files: Vec<TokenFile>,
    pub skills: Vec<TokenBucket>,
    pub tools: Vec<TokenTool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenBucket {
    pub name: String,
    pub tokens: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenFile {
    pub path: String,
    pub tokens: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenTool {
    pub name: String,
    pub tokens: i64,
    /// `None` for the agent's own tools.
    pub server: Option<String>,
}

impl AgentContextUsage {
    pub fn from_json(json: &Value) -> Option<Self> {
        let map = json.as_object()?;
        let items = |name: &str| -> Vec<TokenBucket> {
            as_list_or_empty(map.get(name))
                .iter()
                .filter_map(|v| {
                    let m = v.as_object()?;
                    Some(TokenBucket {
                        name: as_string(m.get("name")).unwrap_or("").to_string(),
                        tokens: as_int(m.get("tokens")).unwrap_or(0),
                    })
                })
                .collect()
        };
        Some(AgentContextUsage {
            used: as_int(map.get("used")).unwrap_or(0),
            max: as_int(map.get("max")),
            categories: items("categories"),
            sections: items("sections"),
            files: as_list_or_empty(map.get("files"))
                .iter()
                .filter_map(|v| {
                    let m = v.as_object()?;
                    Some(TokenFile {
                        path: as_string(m.get("path")).unwrap_or("").to_string(),
                        tokens: as_int(m.get("tokens")).unwrap_or(0),
                    })
                })
                .collect(),
            skills: items("skills"),
            tools: as_list_or_empty(map.get("tools"))
                .iter()
                .filter_map(|v| {
                    let m = v.as_object()?;
                    Some(TokenTool {
                        name: as_string(m.get("name")).unwrap_or("").to_string(),
                        tokens: as_int(m.get("tokens")).unwrap_or(0),
                        server: as_string(m.get("server")).map(str::to_string),
                    })
                })
                .collect(),
        })
    }
}
