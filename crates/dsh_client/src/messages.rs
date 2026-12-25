//! Message actions: fork-at, feedback. Ported from
//! `packages/dsh_client`'s `messages_api.dart`.

use crate::DshClient;
use dsh_core::error::{DshError, DshResult};
use dsh_core::json::{as_list_or_empty, as_map_or_empty, as_string};
use serde_json::{json, Value};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeedbackRating {
    ThumbsUp,
    ThumbsDown,
}

impl FeedbackRating {
    pub fn wire(&self) -> &'static str {
        match self {
            FeedbackRating::ThumbsUp => "thumbs-up",
            FeedbackRating::ThumbsDown => "thumbs-down",
        }
    }

    pub fn parse(wire: &str) -> Option<Self> {
        match wire {
            "thumbs-up" => Some(FeedbackRating::ThumbsUp),
            "thumbs-down" => Some(FeedbackRating::ThumbsDown),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeedbackCategory {
    TaskResult,
    InstructionFollowing,
    ProductInteraction,
    ServiceStability,
    ResourceCost,
    SecurityPrivacyPermission,
    Other,
}

impl FeedbackCategory {
    pub fn wire(&self) -> &'static str {
        match self {
            FeedbackCategory::TaskResult => "task-result",
            FeedbackCategory::InstructionFollowing => "instruction-following",
            FeedbackCategory::ProductInteraction => "product-interaction",
            FeedbackCategory::ServiceStability => "service-stability",
            FeedbackCategory::ResourceCost => "resource-cost",
            FeedbackCategory::SecurityPrivacyPermission => "security-privacy-permission",
            FeedbackCategory::Other => "other",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageFeedback {
    pub message_id: String,
    pub rating: FeedbackRating,
    pub note: Option<String>,
    pub category: Option<String>,
    pub version: String,
}

impl MessageFeedback {
    pub fn from_json(json: &Value) -> Option<Self> {
        let map = json.as_object()?;
        let rating = map.get("rating").and_then(Value::as_str).and_then(FeedbackRating::parse)?;
        Some(MessageFeedback {
            message_id: as_string(map.get("messageId")).unwrap_or("").to_string(),
            rating,
            note: as_string(map.get("note")).map(str::to_string),
            category: as_string(map.get("category")).map(str::to_string),
            version: as_string(map.get("version")).unwrap_or("").to_string(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageFeedbackException {
    pub code: String,
    pub current: Option<MessageFeedback>,
    pub details: Box<serde_json::Map<String, Value>>,
}

impl fmt::Display for MessageFeedbackException {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MessageFeedbackException({})", self.code)
    }
}

impl std::error::Error for MessageFeedbackException {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForkOutcome {
    pub session_id: String,
    pub title: Option<String>,
    pub left_queued: usize,
    /// The child's inbox could not be read, so inherited prompts may remain
    /// without being counted in `left_queued`. The new session still exists.
    pub queue_state_unknown: bool,
}

/// `T` → `T (1)`, `T (1)` → `T (2)`, `T（1）` → `T（2）` (the web client's
/// `increasedForkTitle`).
pub fn bumped_fork_title(title: &str) -> String {
    if let Some((base, digits)) = split_trailing_number(title, '(', ')') {
        return format!("{base}({})", digits + 1);
    }
    if let Some((base, digits)) = split_trailing_number(title, '（', '）') {
        return format!("{base}（{}）", digits + 1);
    }
    format!("{title} (1)")
}

fn split_trailing_number(title: &str, open: char, close: char) -> Option<(&str, i64)> {
    let trimmed = title.strip_suffix(close)?;
    let idx = trimmed.rfind(open)?;
    let digits = &trimmed[idx + open.len_utf8()..];
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((&trimmed[..idx], digits.parse().ok()?))
}

impl DshClient {
    /// `session/fork` through event `at_seq` (inclusive), tidied up like a
    /// branch the person made by hand: inherited prompts are dropped from
    /// the queue, and the title is bumped `T` → `T (1)`.
    pub async fn fork_at(
        &self,
        session_id: &str,
        at_seq: i64,
        source_title: Option<&str>,
        bump_title: bool,
    ) -> DshResult<ForkOutcome> {
        let child = self.fork_session(session_id, Some(at_seq)).await?;
        let projections = self.projections(&child).await.ok().flatten();
        let mut left = 0;
        if let Some(projections) = &projections {
            let inbox = projections.inbox();
            for target in ["next-step", "next-turn"] {
                for queued in inbox.get(target).cloned().unwrap_or_default() {
                    let Some(id) = queued.get("id").and_then(Value::as_str) else {
                        continue;
                    };
                    match self
                        .update_queue(&child, id, None, true, false)
                        .await
                    {
                        Ok(()) => {}
                        Err(DshError::Remote(e)) if e.code == "session/queue-item-not-found" => {}
                        Err(_) => left += 1,
                    }
                }
            }
        }
        let inherited = projections.as_ref().and_then(|p| p.title().map(str::to_string));
        let source = source_title
            .filter(|t| !t.trim().is_empty())
            .map(str::to_string);
        let mut title = if bump_title { None } else { inherited.clone() };
        let desired = if bump_title {
            inherited
                .as_deref()
                .filter(|t| !t.trim().is_empty())
                .map(|t| bumped_fork_title(source.as_deref().unwrap_or(t)))
        } else {
            source
        };
        if let Some(desired) = desired {
            if bump_title || Some(desired.as_str()) != inherited.as_deref() {
                if let Ok(new_title) = self.rename_session(&child, &desired).await {
                    title = Some(new_title);
                }
            }
        }
        Ok(ForkOutcome {
            session_id: child,
            title,
            left_queued: left,
            queue_state_unknown: projections.is_none(),
        })
    }

    /// `messageFeedback/list`: current ratings of `session_id`, oldest first.
    pub async fn list_message_feedback(&self, session_id: &str) -> DshResult<Vec<MessageFeedback>> {
        let value = self
            .rpc()
            .call(
                "messageFeedback/list",
                json!({"request": {"sessionId": session_id}})
                    .as_object()
                    .unwrap()
                    .clone(),
                None,
            )
            .await?;
        let value = unwrap_feedback(value.as_ref()).map_err(|e| {
            DshError::Remote(dsh_core::error::RemoteError {
                code: e.code.clone(),
                message: e.to_string(),
                details: *e.details,
            })
        })?;
        let items = value.as_object().and_then(|m| m.get("items"));
        Ok(as_list_or_empty(items)
            .iter()
            .filter_map(MessageFeedback::from_json)
            .collect())
    }

    /// `messageFeedback/put`: rates reply `message_id`. Pass the stored
    /// `if_version`, or `None` to create (fails with `version-conflict`
    /// when an item exists). Omitting `note` or `category` clears it.
    pub async fn put_message_feedback(
        &self,
        session_id: &str,
        message_id: &str,
        rating: FeedbackRating,
        if_version: Option<&str>,
        note: Option<&str>,
        category: Option<FeedbackCategory>,
    ) -> Result<MessageFeedback, Box<dyn std::error::Error + Send + Sync>> {
        let mut request = serde_json::Map::new();
        request.insert("sessionId".into(), Value::String(session_id.into()));
        request.insert("messageId".into(), Value::String(message_id.into()));
        request.insert("rating".into(), Value::String(rating.wire().into()));
        if let Some(note) = note {
            request.insert("note".into(), Value::String(note.into()));
        }
        if let Some(category) = category {
            request.insert("category".into(), Value::String(category.wire().into()));
        }
        request.insert(
            "ifVersion".into(),
            if_version.map(|v| Value::String(v.into())).unwrap_or(Value::Null),
        );
        let value = self
            .rpc()
            .call(
                "messageFeedback/put",
                json!({"request": request}).as_object().unwrap().clone(),
                None,
            )
            .await
            .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { Box::new(e) })?;
        let value = unwrap_feedback(value.as_ref()).map_err(Box::new)?;
        MessageFeedback::from_json(&value).ok_or_else(|| -> Box<dyn std::error::Error + Send + Sync> {
            Box::new(DshError::Protocol("messageFeedback/put returned no item".into()))
        })
    }

    /// `messageFeedback/delete`: retracts the rating of `message_id`.
    /// Succeeds when nothing is stored.
    pub async fn delete_message_feedback(
        &self,
        session_id: &str,
        message_id: &str,
        if_version: &str,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let value = self
            .rpc()
            .call(
                "messageFeedback/delete",
                json!({"request": {
                    "sessionId": session_id,
                    "messageId": message_id,
                    "ifVersion": if_version,
                }})
                .as_object()
                .unwrap()
                .clone(),
                None,
            )
            .await
            .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { Box::new(e) })?;
        unwrap_feedback(value.as_ref()).map_err(Box::new)?;
        Ok(())
    }
}

/// `messageFeedback/*` answers with a business union (`{ok, value}` /
/// `{ok: false, error}`) inside the transport result.
#[allow(clippy::result_large_err)]
fn unwrap_feedback(result: Option<&Value>) -> Result<Value, MessageFeedbackException> {
    let map = as_map_or_empty(result);
    if map.get("ok") == Some(&Value::Bool(true)) {
        return Ok(map.get("value").cloned().unwrap_or(Value::Null));
    }
    let error = as_map_or_empty(map.get("error"));
    Err(MessageFeedbackException {
        code: as_string(error.get("code")).unwrap_or("unknown").to_string(),
        current: error.get("current").and_then(MessageFeedback::from_json),
        details: Box::new(error.clone()),
    })
}
