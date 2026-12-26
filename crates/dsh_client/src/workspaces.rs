//! Workspaces (`workspace/*`) and the in-app directory browser
//! (`directoryPicker/*`), ported from `packages/dsh_client`'s
//! `workspaces_api.dart`.
//!
//! * a new Workspace goes to the front of the registry order; `insertBefore`
//!   without an anchor moves one to the end;
//! * only `session/create` with a `workspaceId` attaches a Session — a bare
//!   `cwd` inside a Workspace's folder leaves it ungrouped;
//! * deleting a Workspace keeps its folder and Sessions (they become
//!   ungrouped);
//! * `directoryPicker/list` refuses relative or missing paths with
//!   `directory-picker/unreadable`; a native-picker Host refuses it with
//!   `directory-picker/unavailable`.

use crate::DshClient;
use dsh_core::error::{DshError, DshResult, RemoteError};
use dsh_core::json::{as_list_or_empty, as_string, as_string_list};
use serde_json::{json, Value};

pub mod errors {
    /// The folder cannot back a Workspace (missing, a file, relative).
    pub const INVALID_PATH: &str = "workspace/invalid-path";
    /// Another Workspace already has that title.
    pub const NAME_CONFLICT: &str = "workspace/name-conflict";
    pub const NOT_FOUND: &str = "workspace/not-found";
    /// The Host composes the native OS chooser, not the in-app browser.
    pub const PICKER_UNAVAILABLE: &str = "directory-picker/unavailable";
    /// Not fully qualified, missing, or not listable.
    pub const UNREADABLE: &str = "directory-picker/unreadable";
    /// A child of that name is already there.
    pub const EXISTS: &str = "directory-picker/exists";
    pub const CREATE_FAILED: &str = "directory-picker/create-failed";
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Workspace {
    pub workspace_id: String,
    pub path: String,
    pub title: String,
    /// Sessions attached to this workspace (created with `workspaceId`).
    pub session_ids: Vec<String>,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
}

impl Workspace {
    pub fn from_json(json: Option<&Value>) -> Self {
        let map = json.and_then(|v| v.as_object());
        Workspace {
            workspace_id: as_string(map.and_then(|m| m.get("workspaceId"))).unwrap_or("").to_string(),
            path: as_string(map.and_then(|m| m.get("path"))).unwrap_or("").to_string(),
            title: as_string(map.and_then(|m| m.get("title"))).unwrap_or("").to_string(),
            session_ids: as_string_list(map.and_then(|m| m.get("sessionIds"))),
            created_at: as_string(map.and_then(|m| m.get("createdAt"))).map(str::to_string),
            updated_at: as_string(map.and_then(|m| m.get("updatedAt"))).map(str::to_string),
        }
    }
}

/// One folder row of a [`DirectoryLevel`]: a child or a breadcrumb ancestor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryEntry {
    /// Base name (a root crumb carries its full path, e.g. `/`).
    pub name: String,
    /// Absolute Host path; clients never join segments themselves.
    pub path: String,
    /// Dot-prefixed on POSIX; the client decides whether to show it.
    pub hidden: bool,
}

impl DirectoryEntry {
    pub fn from_json(json: &Value) -> Self {
        let map = json.as_object();
        DirectoryEntry {
            name: as_string(map.and_then(|m| m.get("name"))).unwrap_or("").to_string(),
            path: as_string(map.and_then(|m| m.get("path"))).unwrap_or("").to_string(),
            hidden: map.and_then(|m| m.get("hidden")) == Some(&Value::Bool(true)),
        }
    }
}

/// One `directoryPicker/list` level: the folder, its ancestry and its child
/// folders (name-sorted, symlinks to folders included).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryLevel {
    pub path: String,
    /// The Host account's home directory.
    pub home: String,
    /// Root → this folder inclusive; each crumb is a jump target.
    pub crumbs: Vec<DirectoryEntry>,
    pub entries: Vec<DirectoryEntry>,
    /// The Host cut `entries` at its bound (1,000 by default).
    pub truncated: bool,
    /// DSH Remote grants creation per listing. Older plugins omit this flag.
    pub can_create_directory: bool,
}

impl DirectoryLevel {
    pub fn from_json(json: &Value) -> Self {
        let map = json.as_object();
        let path = as_string(map.and_then(|m| m.get("path"))).unwrap_or("").to_string();
        let mut crumbs: Vec<DirectoryEntry> = as_list_or_empty(map.and_then(|m| m.get("crumbs")))
            .iter()
            .map(DirectoryEntry::from_json)
            .collect();
        if crumbs.is_empty() && !path.is_empty() {
            crumbs.push(DirectoryEntry {
                name: path.clone(),
                path: path.clone(),
                hidden: false,
            });
        }
        DirectoryLevel {
            path,
            home: as_string(map.and_then(|m| m.get("home"))).unwrap_or("").to_string(),
            crumbs,
            entries: as_list_or_empty(map.and_then(|m| m.get("entries")))
                .iter()
                .map(DirectoryEntry::from_json)
                .collect(),
            truncated: map.and_then(|m| m.get("truncated")) == Some(&Value::Bool(true)),
            can_create_directory: map.and_then(|m| m.get("canCreateDirectory"))
                == Some(&Value::Bool(true)),
        }
    }

    /// The folder's own name (its last crumb).
    pub fn name(&self) -> &str {
        self.crumbs
            .last()
            .map(|c| c.name.as_str())
            .unwrap_or(&self.path)
    }

    /// The parent folder, or `None` at the filesystem root.
    pub fn parent(&self) -> Option<&DirectoryEntry> {
        self.crumbs.get(self.crumbs.len().checked_sub(2)?)
    }
}

impl DshClient {
    /// Whether this carrier serves the in-app directory browser.
    pub fn can_browse_directories(&self) -> bool {
        self.supports_endpoint("directoryPicker/list")
    }

    /// Local routing only. DSH Remote also needs
    /// [`DirectoryLevel::can_create_directory`].
    pub fn can_create_directories(&self) -> bool {
        self.supports_endpoint("directoryPicker/createDirectory")
    }

    /// `directoryPicker/list`: one level; omit `path` for the Host's home.
    pub async fn browse_directory(&self, path: Option<&str>) -> DshResult<DirectoryLevel> {
        let mut args = serde_json::Map::new();
        if let Some(path) = path {
            args.insert("path".into(), Value::String(path.into()));
        }
        let value = self.rpc().call("directoryPicker/list", args, None).await?;
        Ok(DirectoryLevel::from_json(
            value.as_ref().unwrap_or(&Value::Null),
        ))
    }

    /// `directoryPicker/createDirectory`: one child of `parent`; returns its
    /// absolute path. `name` must be a single path segment.
    pub async fn create_directory(&self, parent: &str, name: &str) -> DshResult<String> {
        let value = self
            .rpc()
            .call(
                "directoryPicker/createDirectory",
                json!({"path": parent, "name": name}).as_object().unwrap().clone(),
                None,
            )
            .await?;
        match value.as_ref().and_then(Value::as_str) {
            Some(path) if !path.is_empty() => Ok(path.to_string()),
            _ => Err(DshError::Remote(RemoteError {
                code: errors::CREATE_FAILED.into(),
                message: "the Host returned no path".into(),
                details: json!({"path": parent}).as_object().unwrap().clone(),
            })),
        }
    }

    /// `workspace/rename`: a unique, non-blank title.
    pub async fn rename_workspace(&self, workspace_id: &str, title: &str) -> DshResult<Workspace> {
        let value = self
            .rpc()
            .call(
                "workspace/rename",
                json!({"request": {"workspaceId": workspace_id, "title": title}})
                    .as_object()
                    .unwrap()
                    .clone(),
                None,
            )
            .await?;
        Ok(Workspace::from_json(
            value.as_ref().and_then(|v| v.as_object()).and_then(|m| m.get("workspace")),
        ))
    }

    /// `workspace/delete`: drops the registration only; the folder and its
    /// Sessions stay (the Sessions become ungrouped).
    pub async fn delete_workspace(&self, workspace_id: &str) -> DshResult<()> {
        self.rpc()
            .call(
                "workspace/delete",
                json!({"request": {"workspaceId": workspace_id}})
                    .as_object()
                    .unwrap()
                    .clone(),
                None,
            )
            .await?;
        Ok(())
    }

    /// `workspace/insertBefore`: moves `workspace_id` before `before_id` (to
    /// the end without one); returns the full registry order.
    pub async fn move_workspace(
        &self,
        workspace_id: &str,
        before_id: Option<&str>,
    ) -> DshResult<Vec<String>> {
        let mut request = serde_json::Map::new();
        request.insert("workspaceId".into(), Value::String(workspace_id.into()));
        if let Some(before_id) = before_id {
            request.insert("beforeWorkspaceId".into(), Value::String(before_id.into()));
        }
        let value = self
            .rpc()
            .call(
                "workspace/insertBefore",
                json!({"request": Value::Object(request)})
                    .as_object()
                    .unwrap()
                    .clone(),
                None,
            )
            .await?;
        Ok(as_string_list(
            value.as_ref().and_then(|v| v.as_object()).and_then(|m| m.get("workspaceIds")),
        ))
    }

    /// `workspace/pinSession`; returns the pin set, most recently pinned
    /// first. Archived Sessions cannot be pinned (archiving clears the pin).
    pub async fn pin_session(&self, session_id: &str) -> DshResult<Vec<String>> {
        let value = self
            .rpc()
            .call(
                "workspace/pinSession",
                json!({"request": {"sessionId": session_id}})
                    .as_object()
                    .unwrap()
                    .clone(),
                None,
            )
            .await?;
        Ok(as_string_list(
            value.as_ref().and_then(|v| v.as_object()).and_then(|m| m.get("pinnedSessionIds")),
        ))
    }

    /// `workspace/unpinSession`; returns the remaining pin set.
    pub async fn unpin_session(&self, session_id: &str) -> DshResult<Vec<String>> {
        let value = self
            .rpc()
            .call(
                "workspace/unpinSession",
                json!({"request": {"sessionId": session_id}})
                    .as_object()
                    .unwrap()
                    .clone(),
                None,
            )
            .await?;
        Ok(as_string_list(
            value.as_ref().and_then(|v| v.as_object()).and_then(|m| m.get("pinnedSessionIds")),
        ))
    }
}
