//! Plugin management over `pluginManager/*`, ported from
//! `packages/dsh_client`'s `plugins_api.dart`.
//!
//! Over the ds-harness-remote relay only the list and enable endpoints are
//! allowed; check `can_install_plugins` before offering installs.

use crate::DshClient;
use dsh_core::error::DshResult;
use dsh_core::json::{as_int, as_list_or_empty, as_map_or_empty, as_string, as_string_list};

fn map_of(value: Option<&Value>) -> Option<&Map<String, Value>> {
    match value {
        Some(Value::Object(m)) => Some(m),
        _ => None,
    }
}
use dsh_core::model::HostEvent;
use serde_json::{json, Map, Value};
use std::time::Duration;

/// Language id (`zh_CN` → `zh-cn`): plugins spell language ids both ways.
fn tag(id: &str) -> String {
    id.to_lowercase().replace('_', "-")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalizedText {
    /// Language id (lowercase, `zh`, `zh-cn`, ...) or `''` for plain text.
    pub values: std::collections::HashMap<String, String>,
}

impl LocalizedText {
    pub fn plain(text: &str) -> Self {
        LocalizedText {
            values: std::iter::once(("".to_string(), text.to_string())).collect(),
        }
    }

    /// Lenient reader: a non-blank string, or a map whose non-blank string
    /// members are kept. `None` when nothing usable remains.
    pub fn from_json(json: &Value) -> Option<Self> {
        if let Value::String(s) = json {
            return (!s.trim().is_empty()).then(|| LocalizedText::plain(s));
        }
        let map = json.as_object()?;
        let values: std::collections::HashMap<String, String> = map
            .iter()
            .filter_map(|(key, value)| {
                value
                    .as_str()
                    .filter(|s| !s.trim().is_empty())
                    .map(|s| (tag(key), s.to_string()))
            })
            .collect();
        (!values.is_empty()).then_some(LocalizedText { values })
    }

    /// Best text for `locale`: exact id, then its language, then any variant
    /// of that language, then plain text written in it, then English (`en`,
    /// then any variant), then plain text, then the first value.
    pub fn resolve(&self, locale: &str) -> String {
        let tagged: std::collections::HashMap<String, &String> = self
            .values
            .iter()
            .map(|(key, value)| (tag(key), value))
            .collect();
        let wanted = tag(locale);
        let language = wanted.split('-').next().unwrap_or("");
        let of = |lang: &str| -> Option<&String> {
            tagged.get(lang).copied().or_else(|| {
                tagged
                    .iter()
                    .find(|(key, _)| key.starts_with(&format!("{lang}-")))
                    .map(|(_, value)| *value)
            })
        };
        let plain = tagged.get("").copied();
        let plain_matches = plain.is_some_and(|text| {
            let has_han = text.chars().any(|c| ('\u{3400}'..='\u{9fff}').contains(&c));
            has_han == (language == "zh")
        });
        tagged
            .get(&wanted)
            .copied()
            .or(of(language))
            .or(plain.filter(|_| plain_matches))
            .or_else(|| of("en"))
            .or(plain)
            .or_else(|| self.values.values().next())
            .cloned()
            .unwrap_or_default()
    }

    pub fn to_json(&self) -> Value {
        if self.values.len() == 1 && self.values.contains_key("") {
            Value::String(self.values[""].clone())
        } else {
            Value::Object(
                self.values
                    .iter()
                    .map(|(k, v)| (k.clone(), Value::String(v.clone())))
                    .collect(),
            )
        }
    }
}

/// Display metadata of a bundle or a row (`meta`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PluginDisplayMeta {
    pub title: Option<LocalizedText>,
    pub description: Option<LocalizedText>,
    /// Base64 image `data:` URL (render as an image, never as markup).
    pub icon: Option<String>,
    /// Local metadata diagnostic; the plugin stays manageable.
    pub error: Option<String>,
}

impl PluginDisplayMeta {
    pub fn from_json(json: Option<&Value>) -> Option<Self> {
        let map = json.and_then(|v| v.as_object())?;
        Some(PluginDisplayMeta {
            title: map.get("title").and_then(LocalizedText::from_json),
            description: map.get("description").and_then(LocalizedText::from_json),
            icon: as_string(map.get("icon")).map(str::to_string),
            error: as_string(map.get("error")).map(str::to_string),
        })
    }
}

/// A package the running DSH version rejects (`incompatible-version`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PluginIncompatibility {
    pub name: String,
    pub version: String,
    pub runtime_version: String,
    /// Unmet requirements keyed `engines.dsh` or by DSH peer package name.
    pub requirements: std::collections::HashMap<String, String>,
}

impl PluginIncompatibility {
    pub fn from_json(json: &Value) -> Self {
        let map = as_map_or_empty(Some(json));
        PluginIncompatibility {
            name: as_string(map.get("name")).unwrap_or("").to_string(),
            version: as_string(map.get("version")).unwrap_or("").to_string(),
            runtime_version: as_string(map.get("runtimeVersion")).unwrap_or("").to_string(),
            requirements: as_map_or_empty(map.get("requirements"))
                .iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect(),
        }
    }
}

/// `error` of a management result or a listed bundle.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PluginManagerError {
    pub code: String,
    pub diagnostic: Option<String>,
    pub incompatible: Vec<PluginIncompatibility>,
}

impl PluginManagerError {
    pub fn from_json(json: Option<&Value>) -> Option<Self> {
        let map = json.and_then(|v| v.as_object())?;
        Some(PluginManagerError {
            code: as_string(map.get("code")).unwrap_or("unknown").to_string(),
            diagnostic: as_string(map.get("diagnostic")).map(str::to_string),
            incompatible: as_list_or_empty(map.get("incompatible"))
                .iter()
                .map(PluginIncompatibility::from_json)
                .collect(),
        })
    }
}

/// One row a bundle's patch inserts.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PluginBundleRow {
    pub row_id: String,
    pub module_name: String,
    pub meta: Option<PluginDisplayMeta>,
    /// Loader entry carrying this row (for `set_plugin_enabled`).
    pub entry_id: Option<String>,
}

impl PluginBundleRow {
    pub fn from_json(json: &Value) -> Self {
        let map = as_map_or_empty(Some(json));
        PluginBundleRow {
            row_id: as_string(map.get("rowId")).unwrap_or("").to_string(),
            module_name: as_string(map.get("moduleName")).unwrap_or("").to_string(),
            meta: PluginDisplayMeta::from_json(map.get("meta")),
            entry_id: as_string(map.get("entryId")).map(str::to_string),
        }
    }
}

/// One `pluginManager/listBundles` item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginBundle {
    pub name: String,
    /// Project-maintained optional bundle or on-demand catalog entry.
    pub official: bool,
    /// `profile`, `installation` or `missing`.
    pub availability: String,
    /// Exact target offered for an on-demand official entry (not installed yet).
    pub install_target_spec: Option<String>,
    pub install_target_version: Option<String>,
    pub version: Option<String>,
    pub meta: Option<PluginDisplayMeta>,
    /// Untranslated `package.json` description.
    pub description: Option<String>,
    /// Selected in the profile manifest (a load error may still skip it).
    pub enabled: bool,
    /// The profile declares this dependency.
    pub installed: bool,
    /// `pnpm add` spec of a profile dependency.
    pub source: Option<String>,
    /// Shipped with the installation for the person to switch on; never removable.
    pub optional: bool,
    pub removable: bool,
    /// `management-required` or `unaddressable`: switches are not available.
    pub read_only_reason: Option<String>,
    pub error: Option<PluginManagerError>,
    pub rows: Vec<PluginBundleRow>,
    pub overrides: Vec<String>,
}

impl PluginBundle {
    pub fn from_json(json: &Value) -> Self {
        let map = as_map_or_empty(Some(json));
        let target = map_of(map.get("installTarget"));
        PluginBundle {
            name: as_string(map.get("name")).unwrap_or("").to_string(),
            official: map.get("official") == Some(&Value::Bool(true)),
            availability: as_string(map.get("availability")).unwrap_or("profile").to_string(),
            install_target_spec: target.and_then(|t| as_string(t.get("spec"))).map(str::to_string),
            install_target_version: target.and_then(|t| as_string(t.get("version"))).map(str::to_string),
            version: as_string(map.get("version")).map(str::to_string),
            meta: PluginDisplayMeta::from_json(map.get("meta")),
            description: as_string(map.get("description")).map(str::to_string),
            enabled: map.get("enabled") == Some(&Value::Bool(true)),
            installed: map.get("installed") == Some(&Value::Bool(true)),
            source: as_string(map.get("source")).map(str::to_string),
            optional: map.get("optional") == Some(&Value::Bool(true)),
            removable: map.get("removable") == Some(&Value::Bool(true)),
            read_only_reason: as_string(map.get("readOnlyReason")).map(str::to_string),
            error: PluginManagerError::from_json(map.get("error")),
            rows: as_list_or_empty(map.get("rows"))
                .iter()
                .map(PluginBundleRow::from_json)
                .collect(),
            overrides: as_string_list(map.get("overrides")),
        }
    }

    pub fn is_on_demand(&self) -> bool {
        self.official && !self.installed && self.availability == "missing" && self.install_target_spec.is_some()
    }

    pub fn title(&self, locale: &str) -> String {
        self.meta
            .as_ref()
            .and_then(|m| m.title.as_ref())
            .map(|t| t.resolve(locale))
            .unwrap_or_else(|| self.name.clone())
    }

    pub fn summary(&self, locale: &str) -> Option<String> {
        self.meta
            .as_ref()
            .and_then(|m| m.description.as_ref())
            .map(|d| d.resolve(locale))
            .or_else(|| self.description.clone())
    }
}

/// One `pluginManager/listPlugins` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginEntry {
    pub entry_id: String,
    pub module_name: String,
    pub meta: Option<PluginDisplayMeta>,
    pub enabled: bool,
    /// `failed`, `pending`, `active`, `loading`, `unloading` or `None`.
    pub fiber_phase: Option<String>,
    pub patch_id: Option<String>,
    pub read_only_reason: Option<String>,
}

impl PluginEntry {
    pub fn from_json(json: &Value) -> Self {
        let map = as_map_or_empty(Some(json));
        PluginEntry {
            entry_id: as_string(map.get("entryId")).unwrap_or("").to_string(),
            module_name: as_string(map.get("moduleName")).unwrap_or("").to_string(),
            meta: PluginDisplayMeta::from_json(map.get("meta")),
            enabled: map.get("enabled") == Some(&Value::Bool(true)),
            fiber_phase: as_string(map.get("fiberPhase")).map(str::to_string),
            patch_id: as_string(map.get("patchId")).map(str::to_string),
            read_only_reason: as_string(map.get("readOnlyReason")).map(str::to_string),
        }
    }
}

/// How a management operation took effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PluginApplication {
    Applied,
    RestartRequired,
    Failed,
    Cancelled,
    Overridden,
    Unknown,
}

impl PluginApplication {
    pub fn parse(value: Option<&Value>) -> Self {
        match value.and_then(Value::as_str) {
            Some("applied") => PluginApplication::Applied,
            Some("restart-required") => PluginApplication::RestartRequired,
            Some("failed") => PluginApplication::Failed,
            Some("cancelled") => PluginApplication::Cancelled,
            Some("overridden") => PluginApplication::Overridden,
            _ => PluginApplication::Unknown,
        }
    }
}

/// The last pnpm run of an operation (`packageResult`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PluginPackageRun {
    pub exit_code: Option<i64>,
    pub output: String,
    pub truncated: bool,
    pub log_path: Option<String>,
    /// Present when the run failed: `network`, `timeout`, `integrity`,
    /// `pnpm-missing`, `not-found`, `no-matching-version`, `disk-full`,
    /// `permission`, `build-blocked`, `unknown`.
    pub kind: Option<String>,
    pub timed_out: bool,
    pub incompatible: Vec<PluginIncompatibility>,
}

impl PluginPackageRun {
    pub fn from_json(json: Option<&Value>) -> Option<Self> {
        let map = json.and_then(|v| v.as_object())?;
        Some(PluginPackageRun {
            exit_code: as_int(map.get("exitCode")),
            output: as_string(map.get("output")).unwrap_or("").to_string(),
            truncated: map.get("truncated") == Some(&Value::Bool(true)),
            log_path: as_string(map.get("logPath")).map(str::to_string),
            kind: as_string(map.get("kind")).map(str::to_string),
            timed_out: map.get("timedOut") == Some(&Value::Bool(true)),
            incompatible: as_list_or_empty(map.get("incompatible"))
                .iter()
                .map(PluginIncompatibility::from_json)
                .collect(),
        })
    }
}

/// Result of install / remove / enable operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginOperationResult {
    pub changed: bool,
    pub application: PluginApplication,
    /// With `restart-required`: `no-hmr`, `package-moved`, `host-module`,
    /// `unmanaged-plugin`, `module-comparison`.
    pub restart_reason: Option<String>,
    /// `remove`, `install` or `enable`.
    pub stage: Option<String>,
    pub target: String,
    pub enabled: Option<bool>,
    pub error: Option<PluginManagerError>,
    pub warnings: Vec<String>,
    pub package_result: Option<PluginPackageRun>,
    /// Bundle an installation added.
    pub bundle: Option<String>,
    /// Installed manifest version (may lag the newest release because of
    /// pnpm's `minimumReleaseAge`).
    pub version: Option<String>,
    /// Packages whose build scripts pnpm blocked; retry with `approved_builds`.
    pub pending_builds: Vec<String>,
    pub approved_builds: Vec<String>,
    /// Registries asked, in order (`None` = pnpm's own configuration).
    pub registries: Vec<Option<String>>,
    /// `registry` or `spec-host`: what the last failed run could not reach.
    pub failed_at: Option<String>,
}

impl PluginOperationResult {
    pub fn from_json(json: &Value) -> Self {
        let map = as_map_or_empty(Some(json));
        PluginOperationResult {
            changed: map.get("changed") == Some(&Value::Bool(true)),
            application: PluginApplication::parse(map.get("application")),
            restart_reason: as_string(map.get("restartReason")).map(str::to_string),
            stage: as_string(map.get("stage")).map(str::to_string),
            target: as_string(map.get("target")).unwrap_or("").to_string(),
            enabled: map.get("enabled").and_then(Value::as_bool),
            error: PluginManagerError::from_json(map.get("error")),
            warnings: as_string_list(map.get("warnings")),
            package_result: PluginPackageRun::from_json(map.get("packageResult")),
            bundle: as_string(map.get("bundle")).map(str::to_string),
            version: as_string(map.get("version")).map(str::to_string),
            pending_builds: as_string_list(map.get("pendingBuilds")),
            approved_builds: as_string_list(map.get("approvedBuilds")),
            registries: as_list_or_empty(map.get("registries"))
                .iter()
                .map(|v| as_string(Some(v)).map(str::to_string))
                .collect(),
            failed_at: as_string(map.get("failedAt")).map(str::to_string),
        }
    }

    pub fn succeeded(&self) -> bool {
        matches!(
            self.application,
            PluginApplication::Applied
                | PluginApplication::RestartRequired
                | PluginApplication::Overridden
        )
    }

    pub fn needs_restart(&self) -> bool {
        self.application == PluginApplication::RestartRequired
    }

    /// `package_result.kind` of a failed run.
    pub fn failure_kind(&self) -> Option<&str> {
        self.package_result.as_ref().and_then(|r| r.kind.as_deref())
    }
}

/// `pluginManager/inspect`: what a spec names, before installing it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PluginInspection {
    Accepted {
        /// `registry`, `path`, `git` or `tarball`.
        kind: String,
        name: Option<String>,
        version: Option<String>,
        description: Option<String>,
        /// Declares a bundle patch; `None` when the spec's form does not say.
        bundle: Option<bool>,
        /// Registry that answered (`None` = pnpm's own configuration).
        registry: Option<String>,
        host: Option<String>,
    },
    Refused {
        /// `network`, `unknown`, `invalid-spec`, `already-installed`,
        /// `not-found`, `not-a-package`, `not-a-bundle`.
        problem: String,
        reason: String,
        registries: Vec<Option<String>>,
    },
}

impl PluginInspection {
    pub fn from_json(json: &Value) -> Self {
        let map = as_map_or_empty(Some(json));
        if map.get("status").and_then(Value::as_str) == Some("refused") {
            PluginInspection::Refused {
                problem: as_string(map.get("problem")).unwrap_or("unknown").to_string(),
                reason: as_string(map.get("reason")).unwrap_or("").to_string(),
                registries: as_list_or_empty(map.get("registries"))
                    .iter()
                    .map(|v| as_string(Some(v)).map(str::to_string))
                    .collect(),
            }
        } else {
            PluginInspection::Accepted {
                kind: as_string(map.get("kind")).unwrap_or("registry").to_string(),
                name: as_string(map.get("name")).map(str::to_string),
                version: as_string(map.get("version")).map(str::to_string),
                description: as_string(map.get("description")).map(str::to_string),
                bundle: map.get("bundle").and_then(Value::as_bool),
                registry: as_string(map.get("registry")).map(str::to_string),
                host: as_string(map.get("host")).map(str::to_string),
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PluginCancelStatus {
    Cancelled,
    NotRunning,
    TooLate,
}

/// `pluginManager/registries`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PluginRegistries {
    pub registry: Option<String>,
    pub fallback_registries: Vec<String>,
    pub resolved: Option<String>,
}

impl PluginRegistries {
    pub fn from_json(json: &Value) -> Self {
        let map = as_map_or_empty(Some(json));
        PluginRegistries {
            registry: as_string(map.get("registry")).map(str::to_string),
            fallback_registries: as_string_list(map.get("fallbackRegistries")),
            resolved: as_string(map.get("resolved")).map(str::to_string),
        }
    }
}

/// `plugin-manager/*` items of the `$events` stream (forwarded by the Host).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PluginManagerEvent {
    InstallState {
        request_id: String,
        phase: String,
        /// Registry of this attempt (`None` = pnpm's own configuration).
        registry: Option<String>,
        attempt_index: Option<i64>,
        attempt_total: Option<i64>,
    },
    /// One chunk of pnpm output; `finished` marks the run's last chunk.
    InstallLog {
        /// Absent for runs without a request id (removals).
        request_id: Option<String>,
        job_id: String,
        argv: Vec<String>,
        stream: String,
        text: String,
        exit_code: Option<i64>,
        finished: bool,
    },
    /// Some management operation completed (`install`, `remove`, `bundle`, ...).
    Changed { reason: Option<String> },
    Other { event: String, args: Vec<Value> },
}

impl PluginManagerEvent {
    /// Maps a [`HostEvent`]; `None` for anything that is not `plugin-manager/*`.
    pub fn from_host_event(event: &HostEvent) -> Option<Self> {
        let HostEvent::Unknown { event: name, raw, .. } = event else {
            return None;
        };
        if !name.starts_with("plugin-manager/") {
            return None;
        }
        let args = as_list_or_empty(raw.get("args"));
        let payload = as_map_or_empty(args.first());
        match name.as_str() {
            "plugin-manager/install-state" => {
                let attempt = map_of(payload.get("attempt"));
                Some(PluginManagerEvent::InstallState {
                    request_id: as_string(payload.get("requestId")).unwrap_or("").to_string(),
                    phase: as_string(payload.get("phase")).unwrap_or("").to_string(),
                    registry: attempt.and_then(|a| as_string(a.get("registry"))).map(str::to_string),
                    attempt_index: attempt.and_then(|a| as_int(a.get("index"))),
                    attempt_total: attempt.and_then(|a| as_int(a.get("total"))),
                })
            }
            "plugin-manager/install-log" => Some(PluginManagerEvent::InstallLog {
                request_id: as_string(payload.get("requestId")).map(str::to_string),
                job_id: as_string(payload.get("jobId")).unwrap_or("").to_string(),
                argv: as_string_list(payload.get("argv")),
                stream: as_string(payload.get("stream")).unwrap_or("stdout").to_string(),
                text: as_string(payload.get("text")).unwrap_or("").to_string(),
                exit_code: as_int(payload.get("exitCode")),
                finished: payload.contains_key("exitCode"),
            }),
            "plugin-manager/changed" => Some(PluginManagerEvent::Changed {
                reason: as_string(payload.get("reason")).map(str::to_string),
            }),
            _ => Some(PluginManagerEvent::Other {
                event: name.clone(),
                args: args.to_vec(),
            }),
        }
    }
}

impl DshClient {
    /// Whether this carrier lets install/remove calls through.
    pub fn can_install_plugins(&self) -> bool {
        self.supports_endpoint("pluginManager/installBundle")
            && self.supports_endpoint("pluginManager/removeBundle")
    }

    pub async fn list_bundles(&self) -> DshResult<Vec<PluginBundle>> {
        let value = self
            .rpc()
            .call("pluginManager/listBundles", Default::default(), None)
            .await?;
        Ok(as_list_or_empty(value.as_ref())
            .iter()
            .map(PluginBundle::from_json)
            .collect())
    }

    pub async fn list_plugins(&self) -> DshResult<Vec<PluginEntry>> {
        let value = self
            .rpc()
            .call("pluginManager/listPlugins", Default::default(), None)
            .await?;
        Ok(as_list_or_empty(value.as_ref())
            .iter()
            .map(PluginEntry::from_json)
            .collect())
    }

    /// Selects or deselects a bundle layer; installed files stay.
    pub async fn set_bundle_enabled(&self, name: &str, enabled: bool) -> DshResult<PluginOperationResult> {
        let value = self
            .rpc()
            .call(
                "pluginManager/setBundleEnabled",
                json!({"name": name, "enabled": enabled})
                    .as_object()
                    .unwrap()
                    .clone(),
                None,
            )
            .await?;
        Ok(PluginOperationResult::from_json(value.as_ref().unwrap_or(&Value::Null)))
    }

    /// Enables or disables one Loader entry (`PluginEntry.entry_id`).
    pub async fn set_plugin_enabled(&self, entry_id: &str, enabled: bool) -> DshResult<PluginOperationResult> {
        let value = self
            .rpc()
            .call(
                "pluginManager/setPluginEnabled",
                json!({"id": entry_id, "enabled": enabled})
                    .as_object()
                    .unwrap()
                    .clone(),
                None,
            )
            .await?;
        Ok(PluginOperationResult::from_json(value.as_ref().unwrap_or(&Value::Null)))
    }

    /// `pluginManager/inspect`: reads what `spec` names (registry asked first:
    /// `registry`; absent, the configured one).
    pub async fn inspect_plugin(&self, spec: &str, registry: Option<&str>) -> DshResult<PluginInspection> {
        let mut args = Map::new();
        args.insert("spec".into(), Value::String(spec.into()));
        if let Some(registry) = registry {
            args.insert(
                "options".into(),
                Value::Object(json!({"registry": registry}).as_object().unwrap().clone()),
            );
        }
        let value = self.rpc().call("pluginManager/inspect", args, None).await?;
        Ok(PluginInspection::from_json(value.as_ref().unwrap_or(&Value::Null)))
    }

    /// `pluginManager/installBundle`. Resolves only after the whole run
    /// (pnpm plus activation), so the call gets a long timeout; pass a
    /// `request_id` to follow plugin-manager events, `cancel_install` or
    /// recover with `wait_for_install` after a lost response.
    #[allow(clippy::too_many_arguments)]
    pub async fn install_bundle(
        &self,
        spec: &str,
        request_id: Option<&str>,
        enabled: Option<bool>,
        save_exact: Option<bool>,
        approved_builds: Option<&[String]>,
        registry: Option<&str>,
        timeout: Duration,
    ) -> DshResult<PluginOperationResult> {
        let mut options = Map::new();
        if let Some(enabled) = enabled {
            options.insert("enabled".into(), Value::Bool(enabled));
        }
        if let Some(save_exact) = save_exact {
            options.insert("saveExact".into(), Value::Bool(save_exact));
        }
        if let Some(request_id) = request_id {
            options.insert("requestId".into(), Value::String(request_id.into()));
        }
        if let Some(builds) = approved_builds {
            options.insert(
                "approvedBuilds".into(),
                Value::Array(builds.iter().map(|b| Value::String(b.clone())).collect()),
            );
        }
        if let Some(registry) = registry {
            options.insert("registry".into(), Value::String(registry.into()));
        }
        let mut args = Map::new();
        args.insert("spec".into(), Value::String(spec.into()));
        if !options.is_empty() {
            args.insert("options".into(), Value::Object(options));
        }
        let value = self.rpc().call("pluginManager/installBundle", args, Some(timeout)).await?;
        Ok(PluginOperationResult::from_json(value.as_ref().unwrap_or(&Value::Null)))
    }

    /// Stops an installation; `cancelled` once its files are restored.
    pub async fn cancel_install(&self, request_id: &str) -> DshResult<PluginCancelStatus> {
        let value = self
            .rpc()
            .call(
                "pluginManager/cancelInstall",
                json!({"requestId": request_id}).as_object().unwrap().clone(),
                Some(Duration::from_secs(5 * 60)),
            )
            .await?;
        let map = as_map_or_empty(value.as_ref());
        Ok(match as_string(map.get("status")).unwrap_or("") {
            "cancelled" => PluginCancelStatus::Cancelled,
            "too-late" => PluginCancelStatus::TooLate,
            _ => PluginCancelStatus::NotRunning,
        })
    }

    /// Waits for an active installation's result; `None` when no installation
    /// with `request_id` is running (that says nothing about how it ended).
    pub async fn wait_for_install(
        &self,
        request_id: &str,
        timeout: Duration,
    ) -> DshResult<Option<PluginOperationResult>> {
        let value = self
            .rpc()
            .call(
                "pluginManager/waitForInstall",
                json!({"requestId": request_id}).as_object().unwrap().clone(),
                Some(timeout),
            )
            .await?;
        Ok(value
            .as_ref()
            .map(PluginOperationResult::from_json))
    }

    /// Unloads and removes a profile-owned bundle.
    pub async fn remove_bundle(&self, name: &str, timeout: Duration) -> DshResult<PluginOperationResult> {
        let value = self
            .rpc()
            .call(
                "pluginManager/removeBundle",
                json!({"name": name}).as_object().unwrap().clone(),
                Some(timeout),
            )
            .await?;
        Ok(PluginOperationResult::from_json(value.as_ref().unwrap_or(&Value::Null)))
    }

    pub async fn plugin_registries(&self) -> DshResult<PluginRegistries> {
        let value = self
            .rpc()
            .call("pluginManager/registries", Default::default(), None)
            .await?;
        Ok(PluginRegistries::from_json(value.as_ref().unwrap_or(&Value::Null)))
    }
}
