//! Session snapshots over one authenticated connection. This module never
//! reconnects, reopens handles or replays mutations. Ported from
//! `packages/dsh_remote`'s `session_transfer.dart`.

use crate::rpc_client::RemoteRpcException;
use crate::tunnel_carrier::RemoteHostSession;
use base64::Engine as _;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

const MAX_SESSION_BYTES: usize = 8 * 1024 * 1024;
const MAX_CHUNK_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionExportEntry {
    pub session_id: String,
    pub through_seq: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionExport {
    pub handle: String,
    pub sessions: Vec<SessionExportEntry>,
    pub chunk_bytes: usize,
}

/// The opaque gzip snapshot and the metadata persisted with its local backup.
/// [`RemoteSessionTransfer::restore`] revalidates both before uploading.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionTransferData {
    pub gzip_bytes: Vec<u8>,
    pub total_bytes: usize,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionImportResult {
    pub session_id: String,
    /// False still means the history was restored; do not import it again.
    pub workspace_attached: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionTransferCancelled;

impl std::fmt::Display for SessionTransferCancelled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SessionTransferCancelledException")
    }
}

impl std::error::Error for SessionTransferCancelled {}

/// A commit was invoked, but its outcome cannot be established locally.
/// Keep the pending record and query [`RemoteSessionTransfer::status`] using
/// the same device identity. Even an unknown status must not trigger an
/// automatic retry: the Host only retains outcomes for five minutes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionImportOutcomeUnknown {
    pub batch_id: String,
    pub request_id: String,
    pub cause: String,
}

impl std::fmt::Display for SessionImportOutcomeUnknown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "SessionImportOutcomeUnknownException: query import status before any further action."
        )
    }
}

impl std::error::Error for SessionImportOutcomeUnknown {}

pub struct RemoteSessionTransfer {
    session: Arc<RemoteHostSession>,
}

impl RemoteSessionTransfer {
    pub fn new(session: Arc<RemoteHostSession>) -> Self {
        RemoteSessionTransfer { session }
    }

    pub fn can_export(&self) -> bool {
        !self.session.is_closed()
            && self
                .session
                .capabilities
                .iter()
                .any(|c| c == "session.transfer.export.v1")
    }

    pub fn can_import(&self) -> bool {
        !self.session.is_closed()
            && self
                .session
                .capabilities
                .iter()
                .any(|c| c == "session.transfer.import.v1")
    }

    pub async fn open_export(
        &self,
        session_id: Option<&str>,
        workspace_id: Option<&str>,
    ) -> Result<SessionExport, RemoteRpcException> {
        self.require_capability("export")?;
        if session_id.is_none() == workspace_id.is_none() {
            return Err(RemoteRpcException::new(
                "INVALID_ARGUMENT",
                "Specify exactly one sessionId or workspaceId.",
            ));
        }
        let scope = match session_id {
            Some(id) => json!({"kind": "session", "sessionId": id}),
            None => json!({"kind": "workspace", "workspaceId": workspace_id.unwrap()}),
        };
        let opened = object(
            &self
                .session
                .rpc
                .call("session.transfer.export.open", json!({"scope": scope}), None)
                .await?,
        )?;
        let handle = string_field(&opened, "handle")?;
        let result = (|| -> Result<SessionExport, RemoteRpcException> {
            let chunk_bytes = chunk_size(opened.get("chunkBytes"))?;
            let Some(sessions) = opened.get("sessions").and_then(Value::as_array) else {
                return Err(invalid("Invalid session export manifest."));
            };
            if sessions.len() > 2048 {
                return Err(invalid("Invalid session export manifest."));
            }
            let mut entries = Vec::with_capacity(sessions.len());
            for value in sessions {
                let entry = object(value)?;
                let through_seq = entry
                    .get("throughSeq")
                    .and_then(Value::as_i64)
                    .filter(|n| *n >= -1)
                    .ok_or_else(|| invalid("Invalid session export boundary."))?;
                entries.push(SessionExportEntry {
                    session_id: string_field(&entry, "sessionId")?,
                    through_seq,
                });
            }
            Ok(SessionExport {
                handle: handle.clone(),
                sessions: entries,
                chunk_bytes,
            })
        })();
        if result.is_err() {
            self.discard("export.close", &handle).await;
        }
        result
    }

    /// Reads compressed bytes only; the Host validates the snapshot's inflated
    /// size and event schema. The caller closes the export in a finally block.
    pub async fn read_session(
        &self,
        export: &SessionExport,
        entry: &SessionExportEntry,
        is_cancelled: Option<&AtomicBool>,
    ) -> Result<SessionTransferData, RemoteRpcException> {
        self.require_capability("export")?;
        let chunk_bytes = export.chunk_bytes;
        let mut bytes: Vec<u8> = Vec::new();
        loop {
            check_cancelled(is_cancelled)?;
            let chunk = object(
                &self
                    .session
                    .rpc
                    .call(
                        "session.transfer.export.read",
                        json!({
                            "handle": export.handle,
                            "sessionId": entry.session_id,
                            "offset": bytes.len(),
                        }),
                        None,
                    )
                    .await?,
            )?;
            if chunk.get("offset").and_then(Value::as_i64) != Some(bytes.len() as i64) {
                return Err(invalid("Invalid session export offset."));
            }
            let Some(encoded) = chunk.get("data").and_then(Value::as_str) else {
                return Err(invalid("Invalid session export chunk."));
            };
            if encoded.len() > chunk_bytes.div_ceil(3) * 4 {
                return Err(invalid("Invalid session export chunk."));
            }
            let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(encoded) else {
                return Err(invalid("Invalid session export Base64."));
            };
            if decoded.len() > chunk_bytes || !is_canonical_standard_base64(encoded, decoded.len()) {
                return Err(invalid("Invalid session export chunk encoding or size."));
            }
            if bytes.len() + decoded.len() > MAX_SESSION_BYTES {
                return Err(too_large());
            }
            bytes.extend_from_slice(&decoded);
            if chunk.contains_key("totalBytes") || chunk.contains_key("sha256") {
                let Some(total_bytes) = chunk.get("totalBytes").and_then(Value::as_i64) else {
                    return Err(invalid("Invalid session export trailer."));
                };
                let Some(digest) = chunk.get("sha256").and_then(Value::as_str) else {
                    return Err(invalid("Invalid session export trailer."));
                };
                let data = SessionTransferData {
                    gzip_bytes: bytes,
                    total_bytes: total_bytes as usize,
                    sha256: digest.to_string(),
                };
                validate_data(&data)?;
                check_cancelled(is_cancelled)?;
                return Ok(data);
            }
            if decoded.is_empty() {
                return Err(invalid("Session export did not advance."));
            }
        }
    }

    pub async fn close_export(&self, export: &SessionExport) -> Result<(), RemoteRpcException> {
        self.session
            .rpc
            .call(
                "session.transfer.export.close",
                json!({"handle": export.handle}),
                None,
            )
            .await?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn restore(
        &self,
        data: &SessionTransferData,
        workspace_id: &str,
        batch_id: &str,
        source_session_id: &str,
        request_id: &str,
        before_commit: &dyn Fn() -> std::pin::Pin<
            Box<dyn std::future::Future<Output = ()> + Send>,
        >,
        is_cancelled: Option<&AtomicBool>,
    ) -> Result<SessionImportResult, Box<dyn std::error::Error + Send + Sync>> {
        self.require_capability("import")
            .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { Box::new(e) })?;
        validate_data(data).map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { Box::new(e) })?;
        check_cancelled(is_cancelled).map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { Box::new(e) })?;
        let mut handle: Option<String> = None;
        let mut commit_started = false;
        let result: Result<SessionImportResult, Box<dyn std::error::Error + Send + Sync>> = async {
            type RestoreError = Box<dyn std::error::Error + Send + Sync>;
            // The block's error type is fixed by this annotation.
            let _: &dyn Fn() -> Result<(), RestoreError> = &|| Ok(());
            let opened = object(
                &self
                    .session
                    .rpc
                    .call(
                        "session.transfer.import.open",
                        json!({
                            "workspaceId": workspace_id,
                            "batchId": batch_id,
                            "sourceSessionId": source_session_id,
                            "formatVersion": 1,
                        }),
                        None,
                    )
                    .await
                    .map_err(|e| -> RestoreError { Box::new(e) })?,
            )
            .map_err(|e| -> RestoreError { Box::new(e) })?;
            handle = Some(string_field(&opened, "handle").map_err(|e| -> RestoreError { Box::new(e) })?);
            let chunk_bytes = chunk_size(opened.get("chunkBytes")).map_err(|e| -> RestoreError { Box::new(e) })?;
            let max_bytes = opened
                .get("maxBytes")
                .and_then(Value::as_i64)
                .filter(|n| *n >= 1 && (*n as usize) <= MAX_SESSION_BYTES)
                .ok_or_else(|| Box::new(invalid("Invalid session import size limit.")))?;
            if data.total_bytes > max_bytes as usize {
                return Err(Box::new(too_large()) as RestoreError);
            }
            let mut offset = 0;
            while offset < data.total_bytes {
                check_cancelled(is_cancelled).map_err(|e| -> RestoreError { Box::new(e) })?;
                let end = (offset + chunk_bytes).min(data.total_bytes);
                let ack = object(
                    &self
                        .session
                        .rpc
                        .call(
                            "session.transfer.import.chunk",
                            json!({
                                "handle": handle.as_deref().unwrap(),
                                "offset": offset,
                                "data": base64::engine::general_purpose::STANDARD.encode(&data.gzip_bytes[offset..end]),
                            }),
                            None,
                        )
                        .await
                        .map_err(|e| -> RestoreError { Box::new(e) })?,
                )
                .map_err(|e| -> RestoreError { Box::new(e) })?;
                if ack.get("receivedBytes").and_then(Value::as_i64) != Some(end as i64) {
                    return Err(Box::new(invalid("Invalid session import acknowledgement.")));
                }
                offset = end;
            }
            check_cancelled(is_cancelled).map_err(|e| -> RestoreError { Box::new(e) })?;
            // The UI must durably save pending IDs before a commit can leave here.
            before_commit().await;
            check_cancelled(is_cancelled).map_err(|e| -> RestoreError { Box::new(e) })?;
            commit_started = true;
            match self
                .session
                .rpc
                .call(
                    "session.transfer.import.commit",
                    json!({
                        "handle": handle.as_deref().unwrap(),
                        "requestId": request_id,
                        "totalBytes": data.total_bytes,
                        "sha256": data.sha256,
                    }),
                    None,
                )
                .await
            {
                Ok(response) => import_result(&response).map_err(|e| -> RestoreError { Box::new(e) }),
                Err(error) => {
                    // An explicit Host error is a known outcome; all other
                    // failures leave the durable pending record authoritative.
                    // Never abort after commit.
                    if !error.is_local && !error.is_transport_closed() {
                        Err(Box::new(error) as RestoreError)
                    } else {
                        Err(Box::new(SessionImportOutcomeUnknown {
                            batch_id: batch_id.to_string(),
                            request_id: request_id.to_string(),
                            cause: error.to_string(),
                        }) as RestoreError)
                    }
                }
            }
        }
        .await;
        if let Some(handle) = &handle {
            if !commit_started {
                self.discard("import.abort", handle).await;
            }
        }
        result
    }

    /// `None` means unknown, including an expired result, not safe to reimport.
    pub async fn status(
        &self,
        batch_id: &str,
        request_id: &str,
    ) -> Result<Option<SessionImportResult>, RemoteRpcException> {
        self.require_capability("import")?;
        let result = object(
            &self
                .session
                .rpc
                .call(
                    "session.transfer.import.status",
                    json!({"batchId": batch_id, "requestId": request_id}),
                    None,
                )
                .await?,
        )?;
        match result.get("status").and_then(Value::as_str) {
            Some("unknown") => Ok(None),
            Some("completed") => Ok(Some(import_result(&Value::Object(result))?)),
            _ => Err(invalid("Invalid session import status.")),
        }
    }

    fn require_capability(&self, operation: &str) -> Result<(), RemoteRpcException> {
        if self.session.is_closed() {
            return Err(RemoteRpcException {
                code: "TRANSPORT_CLOSED".into(),
                message: "The session transfer connection ended.".into(),
                details: None,
                retryable: false,
                is_local: true,
            });
        }
        if !self
            .session
            .capabilities
            .iter()
            .any(|c| c == &format!("session.transfer.{operation}.v1"))
        {
            return Err(RemoteRpcException::new(
                format!("SESSION_TRANSFER_{}_UNSUPPORTED", operation.to_uppercase()),
                format!("Host does not support session {operation}."),
            ));
        }
        Ok(())
    }

    async fn discard(&self, operation: &str, handle: &str) {
        let _ = self
            .session
            .rpc
            .call(
                &format!("session.transfer.{operation}"),
                json!({"handle": handle}),
                Some(Duration::from_secs(5)),
            )
            .await;
    }
}

fn check_cancelled(is_cancelled: Option<&AtomicBool>) -> Result<(), RemoteRpcException> {
    if is_cancelled.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
        return Err(RemoteRpcException::new(
            "SESSION_TRANSFER_CANCELLED",
            "Session transfer cancelled.",
        ));
    }
    Ok(())
}

fn validate_data(data: &SessionTransferData) -> Result<(), RemoteRpcException> {
    if data.total_bytes > MAX_SESSION_BYTES || data.gzip_bytes.len() > MAX_SESSION_BYTES {
        return Err(too_large());
    }
    let digest = Sha256::digest(&data.gzip_bytes);
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    if data.total_bytes < 1
        || data.total_bytes != data.gzip_bytes.len()
        || data.sha256.len() != 64
        || !data.sha256.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        || hex != data.sha256
    {
        return Err(RemoteRpcException {
            code: "SESSION_TRANSFER_INTEGRITY".into(),
            message: "Session snapshot length or SHA-256 mismatch.".into(),
            details: None,
            retryable: false,
            is_local: true,
        });
    }
    Ok(())
}

fn object(value: &Value) -> Result<Map<String, Value>, RemoteRpcException> {
    value
        .as_object()
        .cloned()
        .ok_or_else(|| invalid("Invalid session transfer response."))
}

fn string_field(map: &Map<String, Value>, key: &str) -> Result<String, RemoteRpcException> {
    map.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or_else(|| invalid("Invalid session transfer identifier."))
}

fn chunk_size(value: Option<&Value>) -> Result<usize, RemoteRpcException> {
    value
        .and_then(Value::as_i64)
        .filter(|n| *n >= 1 && (*n as usize) <= MAX_CHUNK_BYTES)
        .map(|n| n as usize)
        .ok_or_else(|| invalid("Invalid session transfer chunk size."))
}

fn import_result(value: &Value) -> Result<SessionImportResult, RemoteRpcException> {
    let result = object(value)?;
    let Some(attached) = result.get("workspaceAttached").and_then(Value::as_bool) else {
        return Err(invalid("Invalid session import result."));
    };
    Ok(SessionImportResult {
        session_id: string_field(&result, "sessionId")?,
        workspace_attached: attached,
    })
}

fn invalid(message: &str) -> RemoteRpcException {
    RemoteRpcException {
        code: "INVALID_MESSAGE".into(),
        message: message.into(),
        details: None,
        retryable: false,
        is_local: true,
    }
}

fn too_large() -> RemoteRpcException {
    RemoteRpcException {
        code: "SESSION_TRANSFER_TOO_LARGE".into(),
        message: "Session snapshot exceeds the 8 MiB limit.".into(),
        details: None,
        retryable: false,
        is_local: true,
    }
}

fn is_canonical_standard_base64(value: &str, decoded_length: usize) -> bool {
    let len = value.len();
    if len == 0 {
        return decoded_length == 0;
    }
    if len % 4 != 0 {
        return false;
    }
    let mut pad = 0;
    if value.ends_with('=') {
        pad = 1;
        if value.len() >= 2 && &value[value.len() - 2..] == "==" {
            pad = 2;
        }
    }
    if (len / 4) * 3 - pad != decoded_length {
        return false;
    }
    let data_end = len - pad;
    let bytes = value.as_bytes();
    for &b in &bytes[..data_end] {
        if !b.is_ascii_alphanumeric() && b != b'+' && b != b'/' {
            return false;
        }
    }
    if pad == 2 {
        let v = value_byte_value(bytes[data_end - 1]);
        if v & 0x0f != 0 {
            return false;
        }
    } else if pad == 1 {
        let v = value_byte_value(bytes[data_end - 1]);
        if v & 0x03 != 0 {
            return false;
        }
    }
    true
}

fn value_byte_value(b: u8) -> u8 {
    match b {
        b'A'..=b'Z' => b - b'A',
        b'a'..=b'z' => b - b'a' + 26,
        b'0'..=b'9' => b - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => 0,
    }
}
