//! Market index format 1, ported from `packages/dsh_client`'s
//! `plugins_api.dart` (the market section).
//!
//! Lenient where the official validator is strict: a plugin that breaks a
//! rule is skipped (recorded in [`MarketIndex::issues`]), an invalid
//! optional member is dropped, versions that break a rule are dropped (the
//! plugin is skipped only when none remain), undeclared category/label/sort-key
//! references are ignored. An error is thrown only when the document is not
//! a format-1 index at all.

use crate::plugins::LocalizedText;
use dsh_core::json::{as_int, as_list_or_empty, as_map_or_empty, as_string, as_string_list};
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};
use url::Url;

/// The index could not be read at all (not JSON, not format 1, no plugin list).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MarketIndexException {
    pub path: String,
    pub reason: String,
}

impl std::fmt::Display for MarketIndexException {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MarketIndexException: {} {}", self.path, self.reason)
    }
}

impl std::error::Error for MarketIndexException {}

/// An entry or member dropped while reading an index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MarketIndexIssue {
    pub path: String,
    pub reason: String,
}

impl std::fmt::Display for MarketIndexIssue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.path, self.reason)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MarketDeclaration {
    pub id: String,
    pub title: LocalizedText,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MarketSortKey {
    pub id: String,
    pub title: LocalizedText,
    pub descending: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MarketSource {
    Npm { registry: Option<String> },
    Git { url: String, commit: String, path: Option<String> },
}

/// What to pass to `install_bundle`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MarketInstallTarget {
    pub spec: String,
    pub registry: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MarketVersion {
    /// Exact SemVer.
    pub version: String,
    pub published_ms: i64,
    pub source: MarketSource,
    /// `engines.dsh` range, unvalidated.
    pub engines_dsh: Option<String>,
}

impl MarketVersion {
    /// `name@version` for npm (with the source registry), or a commit-pinned
    /// `git+<url>.git#<commit>[&path:/<dir>]` for git.
    pub fn install_target(&self, name: &str) -> MarketInstallTarget {
        match &self.source {
            MarketSource::Npm { registry } => MarketInstallTarget {
                spec: format!("{name}@{version}", version = self.version),
                registry: registry.clone(),
            },
            MarketSource::Git { url, commit, path } => {
                let base = if url.ends_with(".git") {
                    url.clone()
                } else {
                    format!("{url}.git")
                };
                let mut spec = format!("git+{base}#{commit}");
                if let Some(path) = path {
                    spec.push_str(&format!("&path:/{path}"));
                }
                MarketInstallTarget {
                    spec,
                    registry: None,
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct MarketPlugin {
    /// npm package name (unique in the index).
    pub name: String,
    pub title: Option<LocalizedText>,
    pub description: Option<LocalizedText>,
    /// Absolute https URL (or same-origin URL) or an image `data:` URL.
    pub icon: Option<String>,
    pub author: Option<String>,
    pub homepage: Option<String>,
    pub repository_url: Option<String>,
    pub repository_directory: Option<String>,
    /// Declared category id.
    pub category: Option<String>,
    pub keywords: Vec<String>,
    /// Declared label ids.
    pub labels: Vec<String>,
    pub sort_keys: HashMap<String, f64>,
    /// Non-empty, newest (highest SemVer precedence) first.
    pub versions: Vec<MarketVersion>,
}

impl MarketPlugin {
    pub fn latest(&self) -> &MarketVersion {
        &self.versions[0]
    }

    pub fn display_title(&self, locale: &str) -> String {
        self.title
            .as_ref()
            .map(|t| t.resolve(locale))
            .unwrap_or_else(|| self.name.clone())
    }

    pub fn display_description(&self, locale: &str) -> Option<String> {
        self.description.as_ref().map(|d| d.resolve(locale))
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct MarketIndex {
    pub url: Url,
    pub title: LocalizedText,
    pub description: Option<LocalizedText>,
    /// In declaration order.
    pub categories: Vec<(String, MarketDeclaration)>,
    pub labels: Vec<(String, MarketDeclaration)>,
    pub sort_keys: Vec<(String, MarketSortKey)>,
    pub plugins: Vec<MarketPlugin>,
    /// Entries and members that were dropped (an empty list for a valid index).
    pub issues: Vec<MarketIndexIssue>,
}

/// Largest decoded payload of an inline `data:` icon, in bytes.
pub const MAX_INLINE_ICON_BYTES: usize = 32 * 1024;

/// Whether `version` is one exact SemVer 2.0.0 version.
pub fn is_exact_semver(version: &str) -> bool {
    parse_semver(version).is_some()
}

fn parse_semver(version: &str) -> Option<(i64, i64, i64, Option<String>)> {
    let (core, rest) = match version.split_once('-') {
        Some((core, pre)) => (core, Some(pre)),
        None => (version, None),
    };
    let core = core.split('+').next().unwrap_or(core);
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3
        || parts.iter().any(|p| {
            p.is_empty()
                || !p.bytes().all(|b| b.is_ascii_digit())
                || (p.len() > 1 && p.starts_with('0'))
        })
    {
        return None;
    }
    let major: i64 = parts[0].parse().ok()?;
    let minor: i64 = parts[1].parse().ok()?;
    let patch: i64 = parts[2].parse().ok()?;
    if let Some(pre) = rest {
        let pre = pre.split('+').next().unwrap_or(pre);
        if pre.is_empty()
            || pre.split('.').any(|part| part.is_empty() || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
        {
            return None;
        }
    }
    Some((major, minor, patch, rest.map(str::to_string)))
}

/// SemVer precedence: negative when `a` < `b`. Invalid versions sort lowest
/// (and compare as strings among themselves).
pub fn compare_semver(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let (ma, mb) = (parse_semver(a), parse_semver(b));
    match (ma, mb) {
        (None, None) => a.cmp(b),
        (None, Some(_)) => Ordering::Less,
        (Some(_), None) => Ordering::Greater,
        (Some(a), Some(b)) => {
            if a.0 != b.0 {
                return a.0.cmp(&b.0);
            }
            if a.1 != b.1 {
                return a.1.cmp(&b.1);
            }
            if a.2 != b.2 {
                return a.2.cmp(&b.2);
            }
            match (&a.3, &b.3) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Greater, // a release outranks its prereleases
                (Some(_), None) => Ordering::Less,
                (Some(pa), Some(pb)) => compare_prerelease(pa, pb),
            }
        }
    }
}

fn compare_prerelease(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let xa: Vec<&str> = a.split('.').collect();
    let xb: Vec<&str> = b.split('.').collect();
    for i in 0..xa.len().min(xb.len()) {
        let na = xa[i].parse::<i64>().ok();
        let nb = xb[i].parse::<i64>().ok();
        let cmp = match (na, nb) {
            (Some(na), Some(nb)) => na.cmp(&nb),
            (Some(_), None) => Ordering::Less, // numeric identifiers rank lower
            (None, Some(_)) => Ordering::Greater,
            (None, None) => xa[i].cmp(xb[i]),
        };
        if cmp != Ordering::Equal {
            return cmp;
        }
    }
    xa.len().cmp(&xb.len())
}

/// Reads a format-1 index (`json` already decoded) fetched from `index_url`.
pub fn parse_market_index(json: &Value, index_url: &Url) -> Result<MarketIndex, MarketIndexException> {
    let Some(root) = json.as_object() else {
        return Err(MarketIndexException {
            path: "$".into(),
            reason: "must be an object".into(),
        });
    };
    if root.get("format").and_then(Value::as_i64) != Some(1) {
        return Err(MarketIndexException {
            path: "$.format".into(),
            reason: "must be 1".into(),
        });
    }
    let raw_plugins = root
        .get("plugins")
        .and_then(Value::as_array)
        .ok_or_else(|| MarketIndexException {
            path: "$.plugins".into(),
            reason: "must be an array".into(),
        })?;
    let mut issues: Vec<MarketIndexIssue> = Vec::new();
    let metadata = as_map_or_empty(root.get("metadata"));

    let categories = declarations(metadata, "categories", &mut issues, |id, value| {
        strict_localized(value.get("title")).map(|title| MarketDeclaration {
            id: id.to_string(),
            title,
        })
    });
    let labels = declarations(metadata, "labels", &mut issues, |id, value| {
        strict_localized(value.get("title")).map(|title| MarketDeclaration {
            id: id.to_string(),
            title,
        })
    });
    let sort_keys = declarations(metadata, "sortKeys", &mut issues, |id, value| {
        let title = strict_localized(value.get("title"))?;
        let order = value.get("order").and_then(Value::as_str)?;
        if order != "asc" && order != "desc" {
            return None;
        }
        Some(MarketSortKey {
            id: id.to_string(),
            title,
            descending: order == "desc",
        })
    });

    let category_ids: HashSet<&str> = categories.iter().map(|(id, _)| id.as_str()).collect();
    let label_ids: HashSet<&str> = labels.iter().map(|(id, _)| id.as_str()).collect();
    let sort_key_ids: HashSet<&str> = sort_keys.iter().map(|(id, _)| id.as_str()).collect();

    let mut names: HashSet<String> = HashSet::new();
    let mut plugins = Vec::new();
    for (position, entry) in raw_plugins.iter().enumerate() {
        let path = format!("$.plugins[{position}]");
        let Some(plugin) = parse_plugin(
            entry,
            &path,
            index_url,
            &category_ids,
            &label_ids,
            &sort_key_ids,
            &mut issues,
        ) else {
            continue;
        };
        if !names.insert(plugin.name.clone()) {
            issues.push(MarketIndexIssue {
                path: format!("{path}.name"),
                reason: format!("duplicates {}", plugin.name),
            });
            continue;
        }
        plugins.push(plugin);
    }

    Ok(MarketIndex {
        url: index_url.clone(),
        title: strict_localized(root.get("title"))
            .unwrap_or_else(|| LocalizedText::plain(index_url.host_str().unwrap_or(""))),
        description: strict_localized(root.get("description")),
        categories,
        labels,
        sort_keys,
        plugins,
        issues,
    })
}

fn declarations<T, F>(
    metadata: &Map<String, Value>,
    key: &str,
    issues: &mut Vec<MarketIndexIssue>,
    read: F,
) -> Vec<(String, T)>
where
    F: Fn(&str, &Map<String, Value>) -> Option<T>,
{
    let mut out = Vec::new();
    let Some(raw) = metadata.get(key).and_then(Value::as_object) else {
        if metadata.contains_key(key) {
            issues.push(MarketIndexIssue {
                path: format!("$.metadata.{key}"),
                reason: "must be an object".into(),
            });
        }
        return out;
    };
    for (id, value) in raw {
        let path = format!("$.metadata.{key}.{id}");
        let parsed = if id.is_empty() {
            None
        } else {
            value.as_object().and_then(|member| read(id, member))
        };
        match parsed {
            Some(parsed) => out.push((id.clone(), parsed)),
            None => issues.push(MarketIndexIssue {
                path,
                reason: "is not a valid declaration".into(),
            }),
        }
    }
    out
}

/// Decodes JSON text and reads it with [`parse_market_index`].
pub fn parse_market_index_text(text: &str, index_url: &Url) -> Result<MarketIndex, MarketIndexException> {
    let json: Value = serde_json::from_str(text).map_err(|e| MarketIndexException {
        path: "$".into(),
        reason: format!("is not JSON ({e})"),
    })?;
    parse_market_index(&json, index_url)
}

/// LocalizedText as format 1 defines it (a map must contain `en` and use
/// language ids); `None` when it does not qualify.
fn strict_localized(value: Option<&Value>) -> Option<LocalizedText> {
    match value {
        Some(Value::String(s)) if !s.trim().is_empty() => Some(LocalizedText::plain(s)),
        Some(Value::Object(map)) => {
            let mut values = HashMap::new();
            for (key, value) in map {
                if !is_language_id(key) {
                    return None;
                }
                let Some(text) = value.as_str() else {
                    return None;
                };
                if text.trim().is_empty() {
                    return None;
                }
                values.insert(key.clone(), text.to_string());
            }
            if values.contains_key("en") {
                Some(LocalizedText { values })
            } else {
                None
            }
        }
        _ => None,
    }
}

fn is_language_id(id: &str) -> bool {
    let mut parts = id.split('-');
    let Some(first) = parts.next() else {
        return false;
    };
    if !(2..=8).contains(&first.len()) || !first.bytes().all(|b| b.is_ascii_lowercase()) {
        return false;
    }
    parts.all(|part| {
        (1..=8).contains(&part.len()) && part.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    })
}

fn non_blank(value: Option<&Value>) -> Option<&str> {
    value.and_then(Value::as_str).filter(|s| !s.trim().is_empty())
}

fn absolute_http(value: Option<&Value>, https_only: bool) -> Option<Url> {
    let text = non_blank(value)?;
    let uri = Url::parse(text).ok()?;
    if uri.scheme() != "https" && (https_only || uri.scheme() != "http") {
        return None;
    }
    if uri.host_str().is_none_or(str::is_empty) || !uri.username().is_empty() {
        return None;
    }
    Some(uri)
}

fn valid_package_path(text: &str) -> bool {
    text.split('/').all(|segment| {
        segment != "."
            && segment != ".."
            && !segment.is_empty()
            && segment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'@' | b'+' | b'-'))
    })
}

fn icon(value: Option<&Value>, index_url: &Url) -> Option<String> {
    let text = non_blank(value)?;
    if let Some(rest) = text.strip_prefix("data:") {
        let (mime, payload) = rest.split_once(";base64,")?;
        if !matches!(mime, "image/svg+xml" | "image/png" | "image/jpeg" | "image/webp") {
            return None;
        }
        if payload.is_empty() || payload.len() % 4 != 0 {
            return None;
        }
        let padding = if payload.ends_with("==") {
            2
        } else if payload.ends_with('=') {
            1
        } else {
            0
        };
        if payload.len() / 4 * 3 - padding > MAX_INLINE_ICON_BYTES {
            return None;
        }
        return Some(text.to_string());
    }
    let resolved = index_url.join(text).ok()?;
    let same_origin = resolved.scheme() == index_url.scheme()
        && resolved.host_str() == index_url.host_str()
        && resolved.port() == index_url.port();
    if resolved.scheme() == "https" || (resolved.scheme() == "http" && same_origin) {
        Some(resolved.to_string())
    } else {
        None
    }
}

fn source(value: Option<&Value>) -> Option<MarketSource> {
    let map = value.and_then(|v| v.as_object())?;
    match map.get("type").and_then(Value::as_str) {
        Some("npm") => {
            let registry = if map.contains_key("registry") {
                let parsed = absolute_http(map.get("registry"), false)?;
                if parsed.query().is_some() || parsed.fragment().is_some() {
                    return None;
                }
                Some(parsed.to_string())
            } else {
                None
            };
            Some(MarketSource::Npm { registry })
        }
        Some("git") => {
            let commit = as_string(map.get("commit"))?;
            let url = absolute_http(map.get("url"), true)?;
            if !is_commit(commit)
                || url.query().is_some()
                || url.fragment().is_some()
                || url.to_string() != map.get("url").and_then(Value::as_str).unwrap_or("")
                || url.path_segments().map(|segments| segments.filter(|s| !s.is_empty()).count()).unwrap_or(0) < 2
                || url
                    .path()
                    .to_ascii_lowercase()
                    .ends_with(".tgz")
                    || url.path().to_ascii_lowercase().ends_with(".tar.gz")
            {
                return None;
            }
            let dir = if map.contains_key("path") {
                let dir = non_blank(map.get("path"))?;
                if !valid_package_path(dir) {
                    return None;
                }
                Some(dir.to_string())
            } else {
                None
            };
            Some(MarketSource::Git {
                url: url.to_string(),
                commit: commit.to_string(),
                path: dir,
            })
        }
        _ => None,
    }
}

fn is_commit(value: &str) -> bool {
    value.len() == 40 && value.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn version(value: Option<&Value>) -> Option<MarketVersion> {
    let map = value.and_then(|v| v.as_object())?;
    let version = as_string(map.get("version"))?;
    if !is_exact_semver(version) {
        return None;
    }
    let published = as_int(map.get("publishTimestamp"))?;
    if !(0..100_000_000_000).contains(&published) {
        return None;
    }
    let source = source(map.get("source"))?;
    let engines = map.get("engines").and_then(|v| v.as_object());
    let range = engines.and_then(|e| non_blank(e.get("dsh")));
    Some(MarketVersion {
        version: version.to_string(),
        published_ms: published * 1000,
        source,
        engines_dsh: range
            .filter(|r| !r.starts_with("workspace:"))
            .map(str::to_string),
    })
}

fn parse_plugin(
    value: &Value,
    path: &str,
    index_url: &Url,
    categories: &HashSet<&str>,
    labels: &HashSet<&str>,
    sort_keys: &HashSet<&str>,
    issues: &mut Vec<MarketIndexIssue>,
) -> Option<MarketPlugin> {
    let Some(map) = value.as_object() else {
        issues.push(MarketIndexIssue {
            path: path.to_string(),
            reason: "must be an object".into(),
        });
        return None;
    };
    let name = as_string(map.get("name"))?;
    if name.len() > 214 || !is_package_name(name) {
        issues.push(MarketIndexIssue {
            path: format!("{path}.name"),
            reason: "must be a valid npm package name".into(),
        });
        return None;
    }
    let mut versions: Vec<MarketVersion> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for (position, raw) in as_list_or_empty(map.get("versions")).iter().enumerate() {
        let Some(version) = version(Some(raw)) else {
            issues.push(MarketIndexIssue {
                path: format!("{path}.versions[{position}]"),
                reason: "is not a valid version entry".into(),
            });
            continue;
        };
        if !seen.insert(version.version.clone()) {
            issues.push(MarketIndexIssue {
                path: format!("{path}.versions[{position}]"),
                reason: "is not a valid version entry".into(),
            });
            continue;
        }
        versions.push(version);
    }
    if versions.is_empty() {
        issues.push(MarketIndexIssue {
            path: format!("{path}.versions"),
            reason: "has no valid version".into(),
        });
        return None;
    }
    versions.sort_by(|a, b| compare_semver(&b.version, &a.version));
    let meta = as_map_or_empty(map.get("metadata"));
    let category = as_string(meta.get("category"));
    let repository = map.get("repository").and_then(|v| v.as_object());
    let repository_url = absolute_http(repository.and_then(|r| r.get("url")), false);
    let directory = repository.and_then(|r| non_blank(r.get("directory")));
    let homepage = absolute_http(map.get("homepage"), false);
    Some(MarketPlugin {
        name: name.to_string(),
        title: map.get("title").and_then(LocalizedText::from_json),
        description: map.get("description").and_then(LocalizedText::from_json),
        icon: icon(map.get("icon"), index_url),
        author: non_blank(map.get("author")).map(str::to_string),
        homepage: homepage.map(|u| u.to_string()),
        repository_url: repository_url.as_ref().map(|u| u.to_string()),
        repository_directory: match (repository_url.is_some(), directory) {
            (true, Some(dir)) if valid_package_path(dir) => Some(dir.to_string()),
            _ => None,
        },
        category: category.filter(|c| categories.contains(c)).map(str::to_string),
        keywords: as_string_list(meta.get("keywords")),
        labels: as_string_list(meta.get("labels"))
            .into_iter()
            .filter(|label| labels.contains(label.as_str()))
            .collect(),
        sort_keys: as_map_or_empty(meta.get("sortKeys"))
            .iter()
            .filter_map(|(key, value)| {
                value
                    .as_f64()
                    .filter(|n| n.is_finite())
                    .filter(|_| sort_keys.contains(key.as_str()))
                    .map(|n| (key.clone(), n))
            })
            .collect(),
        versions,
    })
}

fn is_package_name(name: &str) -> bool {
    let rest = name.strip_prefix('@').unwrap_or(name);
    let (scope, pkg) = match rest.split_once('/') {
        Some((scope, pkg)) => (Some(scope), pkg),
        None => (None, rest),
    };
    let valid = |s: &str| {
        !s.is_empty()
            && s.bytes().next().is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'~' | b'-'))
    };
    valid(pkg) && scope.is_none_or(valid)
}
