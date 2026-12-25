//! The official session-log download (`@deepseek-ai/dsh-session-log-export`,
//! the Web client's `/export` and "下载 Session 日志"):
//! `GET /api/session.export?sessionId=…&includeDescendants=true` streams
//! the session tree (the session, its child sessions, their attachments) as
//! one ZIP. It is an HTTP route, so only the HTTP carrier (local engine, SSH
//! tunnel) can fetch it; the relay tunnel cannot.
//! Ported from `packages/dsh_client`'s `session_export.dart`.

use crate::DshClient;
use dsh_core::error::{DshError, DshResult, RemoteError};
use std::time::Duration;

/// The archive's file name, as the Host and the official client name it.
pub fn session_log_zip_name(session_id: &str) -> String {
    format!(
        "dsh-session-{}.zip",
        session_id
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            })
            .collect::<String>()
    )
}

impl DshClient {
    /// Whether `export_session_log` can reach the Host's download route.
    pub fn can_export_session_log(&self) -> bool {
        self.http_carrier().is_some()
    }

    /// The ZIP of `session_id` and its descendants. Throws
    /// `session-export/unsupported` over the relay tunnel and
    /// `session-export/http-<status>` when the Host refuses.
    pub async fn export_session_log(&self, session_id: &str) -> DshResult<Vec<u8>> {
        let Some(carrier) = self.http_carrier() else {
            return Err(DshError::Remote(RemoteError {
                code: "session-export/unsupported".into(),
                message: "The session-log download is an HTTP route; this connection cannot fetch it.".into(),
                details: serde_json::json!({"sessionId": session_id})
                    .as_object()
                    .unwrap()
                    .clone(),
            }));
        };
        let response = carrier
            .connection()
            .get_with_query(
                "/api/session.export",
                &[
                    ("sessionId", session_id),
                    ("includeDescendants", "true"),
                ],
                Some(Duration::from_secs(5 * 60)),
            )
            .await?;
        if response.status_code == 200 {
            return Ok(response.body);
        }
        Err(DshError::Remote(RemoteError {
            code: format!("session-export/http-{}", response.status_code),
            message: format!(
                "session.export: HTTP {} {}",
                response.status_code,
                response.text()
            )
            .trim_end()
            .to_string(),
            details: serde_json::json!({"sessionId": session_id})
                .as_object()
                .unwrap()
                .clone(),
        }))
    }
}
