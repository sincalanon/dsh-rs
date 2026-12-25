//! The `todos` projection (`@deepseek-ai/dsh-tool-todo`) over a follow
//! window. Ported from `packages/dsh_client`'s `todos_fold.dart`.

use crate::model::{SessionLogEvent, SessionProjections};
use dsh_core::json::{as_list_or_empty, as_string};
use serde_json::Value;

/// The session's current todo list, folded the way the Host folds its
/// `todos` projection: each `todo/write` replaces the list, the next
/// `turn/start` clears it, `turn/end` keeps the list just finished.
///
/// Starts from the snapshot's `todos` value (as of
/// [`SessionProjections::as_of_seq`]) and applies only the events after it;
/// when the snapshot carries no `todos` key (an older Host) the whole
/// loaded log is folded. `None` when there is no current list.
pub fn fold_todos(
    projections: &SessionProjections,
    events: &[SessionLogEvent],
) -> Option<Vec<TodoItem>> {
    let seeded = projections.has("todos");
    let mut current: Option<Vec<TodoItem>> = if seeded {
        projections
            .values
            .get("todos")
            .and_then(Value::as_array)
            .map(|list| {
                list.iter()
                    .filter_map(TodoItem::from_json)
                    .collect()
            })
    } else {
        None
    };
    let after = if seeded {
        projections.as_of_seq
    } else {
        -1
    };
    for event in events {
        if event.seq <= after {
            continue;
        }
        match event.type_.as_str() {
            "todo/write" => {
                current = Some(
                    as_list_or_empty(event.data.get("todos"))
                        .iter()
                        .filter_map(TodoItem::from_json)
                        .collect(),
                );
            }
            "turn/start" => current = None,
            _ => {}
        }
    }
    current
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TodoItem {
    /// `pending`, `in_progress`, `completed`.
    pub status: String,
    pub content: String,
}

impl TodoItem {
    pub fn from_json(json: &Value) -> Option<Self> {
        let map = json.as_object()?;
        Some(TodoItem {
            status: as_string(map.get("status")).unwrap_or("").to_string(),
            content: as_string(map.get("content")).unwrap_or("").to_string(),
        })
    }
}
