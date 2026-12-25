//! Permanent deletion is an optional, guarded `dsh-go` Host capability.
//! Stock/old Hosts and relay-only carriers must never fall back to archive.
//! Ported from `packages/dsh_client`'s `session_deletion_api.dart`.

use crate::DshClient;
use dsh_core::error::{DshError, DshResult, RemoteError};
use dsh_core::json::{as_string, try_decode_json};
use std::time::Duration;

pub const SESSION_DELETION_CAPABILITY_PATH: &str = "/dsh-go/v1/sessions/deletion";
pub const SESSION_DELETION_PATH: &str = "/dsh-go/v1/sessions/delete";
const MAX_REPLY_BYTES: usize = 8192;

impl DshClient {
    /// A fresh capability read, not inferred from the release or bridge
    /// version. It uses the same authenticated GET transport as the rest of
    /// the bridge API; a missing route, a login page or another plugin's
    /// JSON is *not* proof of support.
    pub async fn supports_session_deletion(&self, timeout: Duration) -> DshResult<bool> {
        let Some(carrier) = self.http_carrier() else {
            return Ok(false);
        };
        let response = carrier
            .connection()
            .get(SESSION_DELETION_CAPABILITY_PATH, Some(timeout))
            .await?;
        if matches!(response.status_code, 404 | 405 | 501) {
            return Ok(false);
        }
        if response.status_code != 200 {
            return Err(DshError::Http {
                status_code: response.status_code,
                message: "session deletion capability is unavailable".into(),
                body: response.text(),
            });
        }
        let body = try_decode_json(&response.text())
            .and_then(|v| v.as_object().cloned());
        Ok(response.content_type == "application/json"
            && body.as_ref().is_some_and(|b| {
                b.get("version").and_then(serde_json::Value::as_i64) == Some(1)
                    && b.get("supported") == Some(&serde_json::Value::Bool(true))
            }))
    }

    /// Deletes exactly one confirmed session; the Host also removes the
    /// subagent sessions that chat started. Never retries or follows
    /// redirects: after a lost response the outcome is unknown, not safe to
    /// replay blindly. The caller must separately hold and recheck its
    /// Host/generation authority.
    pub async fn delete_session_permanently(
        &self,
        session_id: &str,
        timeout: Duration,
    ) -> DshResult<()> {
        if session_id.is_empty()
            || session_id.len() > 256
            || session_id.bytes().any(|b| b < 0x20 || b == 0x7f)
        {
            return Err(DshError::Protocol("invalid sessionId".into()));
        }
        let Some(carrier) = self.http_carrier() else {
            return Err(DshError::Remote(RemoteError {
                code: "unavailable".into(),
                message: "this carrier cannot delete sessions".into(),
                details: Default::default(),
            }));
        };
        let response = carrier
            .connection()
            .post_json(
                SESSION_DELETION_PATH,
                &serde_json::json!({"sessionId": session_id}),
                Some(timeout),
            )
            .await?;
        if response.body.len() > MAX_REPLY_BYTES {
            return Err(DshError::Protocol("session deletion reply too large".into()));
        }
        let body = if response.content_type == "application/json" {
            try_decode_json(&response.text()).and_then(|v| v.as_object().cloned())
        } else {
            None
        };
        if response.status_code != 200 {
            let error = body.as_ref().and_then(|b| b.get("error").and_then(|v| v.as_object()));
            if let Some(code) = error.and_then(|e| as_string(e.get("code"))) {
                if !code.is_empty() && code.len() <= 80 {
                    return Err(DshError::Remote(RemoteError {
                        code: code.to_string(),
                        message: "Host refused session deletion".into(),
                        details: Default::default(),
                    }));
                }
            }
            if matches!(response.status_code, 404 | 405 | 501) {
                return Err(DshError::Remote(RemoteError {
                    code: "unavailable".into(),
                    message: "session deletion is not supported".into(),
                    details: Default::default(),
                }));
            }
            return Err(DshError::Http {
                status_code: response.status_code,
                message: "session deletion request failed".into(),
                body: response.text(),
            });
        }
        if body.as_ref().is_some_and(|b| {
            b.get("deleted") == Some(&serde_json::Value::Bool(true))
                && b.get("sessionId").and_then(serde_json::Value::as_str) == Some(session_id)
        }) {
            Ok(())
        } else {
            Err(DshError::Protocol(
                "session deletion reply did not confirm the requested session".into(),
            ))
        }
    }
}
