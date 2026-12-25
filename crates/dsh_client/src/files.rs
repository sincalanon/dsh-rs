//! Reading a file the Session's filesystem can see (deliverables, generated
//! images), wherever the Host runs. Ported from `packages/dsh_client`'s
//! `files_api.dart`.
//!
//! * `workspaceFiles/stat` (JSON) names the file and its size on every
//!   carrier.
//! * Bytes: `workspaceFiles/readBytes` byte windows (multipart over HTTP,
//!   base64 over older remote tunnels). Should a Host's HTTP answer not
//!   decode, the HTTP carrier falls back to the authenticated
//!   `GET /api/file?path=<absolute>` route (whole file, capped by the
//!   Host's image byte limit, 20 MiB by default).
//! * `officeKit/render` (older Hosts: `officeToPdf/render`): Office preview
//!   (the Host converts DOC/DOCX/XLS/XLSX/PPT/PPTX with LibreOffice).

use crate::DshClient;
use base64::Engine as _;
use dsh_core::error::{DshError, DshResult, RemoteError};
use dsh_core::json::{as_int, as_list_or_empty, as_map_or_empty, as_string};
use serde_json::{json, Value};
use std::time::Duration;

/// One regular file as the Host sees it (`workspaceFiles/stat`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DshFileStat {
    /// Symlinks resolved, in the Host's execution world.
    pub absolute_path: String,
    /// Opaque freshness token.
    pub version: String,
    /// Size, when the backend reports it.
    pub bytes: Option<i64>,
}

impl DshFileStat {
    pub fn from_json(json: &Value) -> Self {
        let map = as_map_or_empty(Some(json));
        DshFileStat {
            absolute_path: as_string(map.get("absolutePath")).unwrap_or("").to_string(),
            version: as_string(map.get("version")).unwrap_or("").to_string(),
            bytes: as_int(map.get("bytes")),
        }
    }
}

/// Byte window size for paged reads (the Host caps one window at 2 MiB).
pub const FILE_WINDOW_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfficeRender {
    pub pdf: Vec<u8>,
    pub missing_fonts: Vec<String>,
}

/// Async chunk consumer for `read_file`.
pub type ChunkSink<'a> = &'a mut dyn FnMut(&[u8]) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;

impl DshClient {
    /// `workspaceFiles/stat`: `path` absolute or relative to the Session's
    /// working directory; files outside the workspace are allowed.
    pub async fn stat_file(&self, session_id: &str, path: &str) -> DshResult<DshFileStat> {
        let value = self
            .rpc()
            .call(
                "workspaceFiles/stat",
                json!({"workspaceFileScopeId": session_id, "path": path})
                    .as_object()
                    .unwrap()
                    .clone(),
                None,
            )
            .await?;
        Ok(DshFileStat::from_json(value.as_ref().unwrap_or(&Value::Null)))
    }

    /// Whether this client can read raw file bytes at all.
    pub fn can_read_file_bytes(&self) -> bool {
        self.supports_endpoint("workspaceFiles/readBytes")
    }

    /// Streams a file's bytes to `on_chunk`, in order; returns the byte count.
    pub async fn read_file(
        &self,
        session_id: &str,
        path: &str,
        on_chunk: ChunkSink<'_>,
        on_progress: &mut dyn FnMut(usize, Option<i64>),
        max_bytes: Option<usize>,
    ) -> DshResult<usize> {
        let stat = self.stat_file(session_id, path).await?;
        let total = stat.bytes;
        if let (Some(max), Some(total)) = (max_bytes, total) {
            if (total as usize) > max {
                return Err(DshError::Remote(RemoteError {
                    code: "workspace-file/too-large".into(),
                    message: format!("\"{path}\" is {total} bytes (limit {max})"),
                    details: json!({"path": path, "limit": max})
                        .as_object()
                        .unwrap()
                        .clone(),
                }));
            }
        }
        on_progress(0, total);
        if !self.supports_endpoint("workspaceFiles/readBytes") {
            return Err(DshError::Remote(RemoteError {
                code: "workspace-file/unsupported".into(),
                message: "this connection cannot read file bytes".into(),
                details: json!({"path": path}).as_object().unwrap().clone(),
            }));
        }
        let mut delivered = 0usize;
        match self
            .read_windows(
                session_id,
                path,
                &mut |chunk| {
                    delivered += chunk.len();
                    on_chunk(chunk)
                },
                on_progress,
                max_bytes,
                total,
                (!stat.version.is_empty()).then(|| stat.version.clone()),
            )
            .await
        {
            Ok(count) => Ok(count),
            Err(DshError::Protocol(_)) => {
                // An HTTP answer this client cannot decode: the plain file
                // route, if nothing has been handed out yet.
                if delivered > 0 {
                    return Err(DshError::Protocol(
                        "HTTP answer could not be decoded".into(),
                    ));
                }
                let absolute = if stat.absolute_path.is_empty() {
                    path
                } else {
                    &stat.absolute_path
                };
                let bytes = self.read_whole(absolute, path, max_bytes).await?;
                on_chunk(&bytes).await;
                on_progress(bytes.len(), total.or(Some(bytes.len() as i64)));
                Ok(bytes.len())
            }
            Err(other) => Err(other),
        }
    }

    /// The whole file in memory (small files: thumbnails, previews).
    pub async fn read_file_bytes(
        &self,
        session_id: &str,
        path: &str,
        max_bytes: Option<usize>,
    ) -> DshResult<Vec<u8>> {
        let builder = std::sync::Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let builder_clone = builder.clone();
        self.read_file(
            session_id,
            path,
            &mut |chunk| {
                let builder = builder_clone.clone();
                let chunk = chunk.to_vec();
                Box::pin(async move {
                    builder.lock().await.extend_from_slice(&chunk);
                })
            },
            &mut |_, _| {},
            max_bytes,
        )
        .await?;
        let mut guard = builder.lock().await;
        Ok(std::mem::take(&mut *guard))
    }

    #[allow(clippy::too_many_arguments)]
    async fn read_windows(
        &self,
        session_id: &str,
        path: &str,
        on_chunk: ChunkSink<'_>,
        on_progress: &mut dyn FnMut(usize, Option<i64>),
        max_bytes: Option<usize>,
        total: Option<i64>,
        mut expected_version: Option<String>,
    ) -> DshResult<usize> {
        let mut offset = 0usize;
        loop {
            let value = self
                .rpc()
                .call(
                    "workspaceFiles/readBytes",
                    json!({
                        "workspaceFileScopeId": session_id,
                        "path": path,
                        "options": {"range": {"offset": offset, "length": FILE_WINDOW_BYTES}},
                    })
                    .as_object()
                    .unwrap()
                    .clone(),
                    None,
                )
                .await?;
            let map = as_map_or_empty(value.as_ref());
            if let Some(version) = as_string(map.get("version")).filter(|v| !v.is_empty()) {
                if let Some(expected) = &expected_version {
                    if version != expected {
                        return Err(DshError::Remote(RemoteError {
                            code: "workspace-file/changed".into(),
                            message: format!("\"{path}\" changed while reading"),
                            details: json!({"path": path}).as_object().unwrap().clone(),
                        }));
                    }
                } else {
                    expected_version = Some(version.to_string());
                }
            }
            let data = bytes_of(map.get("data"));
            offset += data.len();
            if let Some(max) = max_bytes {
                if offset > max {
                    return Err(DshError::Remote(RemoteError {
                        code: "workspace-file/too-large".into(),
                        message: format!("\"{path}\" exceeds {max} bytes"),
                        details: json!({"path": path, "limit": max})
                            .as_object()
                            .unwrap()
                            .clone(),
                    }));
                }
            }
            if !data.is_empty() {
                on_chunk(&data).await;
            }
            on_progress(offset, as_int(map.get("bytes")).or(total));
            if map.get("eof") == Some(&Value::Bool(true)) || data.is_empty() {
                return Ok(offset);
            }
        }
    }

    /// The whole-file fallback only exists on the HTTP carrier; the
    /// mux-level `DshClient` cannot downcast its `Arc<dyn Carrier>`, so
    /// callers that need it should use `DshClient::http_connection`.
    async fn read_whole(
        &self,
        _absolute: &str,
        _path: &str,
        _max_bytes: Option<usize>,
    ) -> DshResult<Vec<u8>> {
        Err(DshError::Protocol(
            "whole-file fallback requires an HTTP carrier".into(),
        ))
    }

    /// `officeKit/render` (older Hosts: `officeToPdf/render`): Office to PDF
    /// for a foreground preview, including unavailable font names.
    pub async fn render_office_pdf(
        &self,
        session_id: &str,
        path: &str,
    ) -> DshResult<OfficeRender> {
        const CURRENT: &str = "officeKit/render";
        const LEGACY: &str = "officeToPdf/render";
        if !self.supports_endpoint(CURRENT) && !self.supports_endpoint(LEGACY) {
            return Err(DshError::Remote(RemoteError {
                code: "workspace-file/unsupported".into(),
                message: "this connection cannot convert Office files".into(),
                details: json!({"path": path}).as_object().unwrap().clone(),
            }));
        }
        let render = |endpoint: &'static str| {
            let args = json!({
                "workspaceFileScopeId": session_id,
                "path": path,
                "priority": "foreground",
            })
            .as_object()
            .unwrap()
            .clone();
            self.rpc().call(endpoint, args, Some(Duration::from_secs(3 * 60)))
        };
        let result = if !self.supports_endpoint(CURRENT) {
            render(LEGACY).await?
        } else {
            match render(CURRENT).await {
                Ok(result) => result,
                Err(error) => {
                    if !self.supports_endpoint(LEGACY)
                        || !is_remote_endpoint_absent(&error, CURRENT)
                    {
                        return Err(error);
                    }
                    render(LEGACY).await?
                }
            }
        };
        let map = as_map_or_empty(result.as_ref());
        Ok(OfficeRender {
            pdf: bytes_of(map.get("data")),
            missing_fonts: as_list_or_empty(map.get("missingFonts"))
                .iter()
                .filter_map(|f| as_string(Some(f)).map(str::to_string))
                .collect(),
        })
    }
}

fn is_remote_endpoint_absent(error: &DshError, _endpoint: &str) -> bool {
    matches!(error, DshError::Remote(e) if e.code == "METHOD_NOT_ALLOWED" || e.code == "gateway/internal")
}

/// Binary `data`: bytes over HTTP (multipart), base64 over the remote
/// tunnel, a JSON byte array from a test double.
fn bytes_of(data: Option<&Value>) -> Vec<u8> {
    match data {
        Some(Value::String(s)) => base64::engine::general_purpose::STANDARD
            .decode(s)
            .unwrap_or_default(),
        Some(Value::Array(list)) => list
            .iter()
            .filter_map(|v| v.as_i64().map(|n| n as u8))
            .collect(),
        _ => Vec::new(),
    }
}
