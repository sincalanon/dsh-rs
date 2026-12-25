//! `dsh_core` carrier over an authenticated ds-harness-remote connection:
//! maps `DshRpc` / `DshMux` onto the Typert Remote tunnel RPCs
//! (`harness.remote.call`, `harness.remote.stream.open|close`,
//! `harness.remote.transfer.*`) and events (`harness.remote.frame`,
//! `harness.remote.stream.closed`). Ported from
//! `packages/dsh_remote`'s `carrier/tunnel_carrier.dart`.
//!
//! Unary calls become `harness.remote.call`; each [`DshMux`] link is one
//! secure connection whose logical streams map to
//! `harness.remote.stream.*`. A lost data plane or refused recovery is
//! reported as link loss, so [`DshMux`] reconnects (new connection, new
//! `$events` generation, streams reopened) with its backoff.
//!
//! Differences from the local carrier that callers see:
//! * only [`HARNESS_REMOTE_ALLOWLIST`] endpoints (others: `METHOD_NOT_ALLOWED`);
//! * no uplink items on streams ([`Carrier::supports_uplink`] is false);
//! * requests above 2 MiB use chunked transfers (Host must declare
//!   `harness.remote.transfer.v1`); the message limit starts at 4 MiB;
//! * Host / tunnel refusals (`METHOD_NOT_ALLOWED`, `RPC_TIMEOUT`,
//!   `RATE_LIMITED`, ...) surface as `{ok: false}` [`RpcResult::Err`]s.

use crate::protocol::uuid_v7;
use crate::rpc_client::{RemoteEvent, RemoteRpcClient, RemoteRpcException};
use dsh_core::carrier::{Carrier, FrameHandler, LossHandler, MuxLink, MuxOptions};
use dsh_core::error::{DshError, DshResult, RemoteError};
use dsh_core::json::{as_int, as_map, as_map_or_empty, as_string};
use dsh_core::rpc::RpcResult;
use base64::Engine as _;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

/// Requests above this go through `harness.remote.transfer.*`.
pub const DIRECT_REMOTE_CALL_BYTES: usize = 2 * 1024 * 1024;
/// Decoded bytes per transfer chunk.
pub const REMOTE_TRANSFER_CHUNK_BYTES: usize = 512 * 1024;
/// Largest transferred request or response.
pub const MAX_REMOTE_TRANSFER_BYTES: usize = 288 * 1024 * 1024;

#[allow(dead_code)]
const SPEECH_TIMEOUT: Duration = Duration::from_secs(3 * 60);

/// Why a remote connection attempt failed or a live one dropped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteFailure {
    pub code: String,
    /// English diagnostic; map `code` to UI text instead of showing this.
    pub message: String,
    pub retryable: bool,
}

impl RemoteFailure {
    pub fn new(code: impl Into<String>, message: impl Into<String>, retryable: bool) -> Self {
        RemoteFailure {
            code: code.into(),
            message: message.into(),
            retryable,
        }
    }
}

/// Thrown by session openers (account operations).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteConnectException {
    pub failure: Box<RemoteFailure>,
}

impl RemoteConnectException {
    pub fn code(&self) -> &str {
        &self.failure.code
    }
}

impl std::fmt::Display for RemoteConnectException {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "RemoteConnectException({}): {}",
            self.failure.code, self.failure.message
        )
    }
}

impl std::error::Error for RemoteConnectException {}

/// One live, authenticated connection to a Host, after
/// `harness.transport.describe`.
pub struct RemoteHostSession {
    pub rpc: Arc<RemoteRpcClient>,
    /// `harness.transport.describe` capabilities (`harness.remote.v3`,
    /// `harness.remote.transfer.v1`, `remote.history.compact.v1`,
    /// `harness.terminal.v1`, `dshgo.agents-only.v1`, ...).
    pub capabilities: Vec<String>,
    pub harness_version: Option<String>,
    /// False when the Host runs agents-only (no local DSH engine).
    pub has_dsh: bool,
    /// Agent-host gateway identity reported by `harness.transport.describe`.
    pub gateway_id: Option<String>,
    pub transport: String,
    #[allow(dead_code)]
    has_issued_receipt: AtomicBool,
}

impl RemoteHostSession {
    pub fn new(
        rpc: Arc<RemoteRpcClient>,
        capabilities: Vec<String>,
        harness_version: Option<String>,
        has_dsh: bool,
        gateway_id: Option<String>,
        transport: String,
    ) -> Self {
        RemoteHostSession {
            rpc,
            capabilities,
            harness_version,
            has_dsh,
            gateway_id,
            transport,
            has_issued_receipt: AtomicBool::new(false),
        }
    }

    pub fn supports_transfer(&self) -> bool {
        self.capabilities.iter().any(|c| c == "harness.remote.transfer.v1")
    }

    pub fn supports_stream_transfer(&self) -> bool {
        self.capabilities
            .iter()
            .any(|c| c == "harness.remote.stream.transfer.v1")
    }

    pub fn is_closed(&self) -> bool {
        self.rpc.is_closed()
    }

    pub async fn close(&self) {
        self.rpc.close().await;
    }
}

/// Opens a [`RemoteHostSession`]; throws [`RemoteConnectException`].
/// `previous` is the failure of the last attempt (e.g. `TOKEN_EXPIRED`
/// asks the opener to refresh the access token first).
pub type RemoteSessionOpener = Arc<
    dyn Fn(Option<&RemoteFailure>) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<Arc<RemoteHostSession>, RemoteConnectException>> + Send>,
        > + Send
        + Sync,
>;

pub struct RemoteTunnelCarrier {
    host_id: String,
    open: RemoteSessionOpener,
    call_timeout: Duration,
    #[allow(dead_code)]
    stream_control_timeout: Duration,
    health_interval: Duration,
    health_timeout: Duration,
    inner: Mutex<CarrierInner>,
    open_lock: tokio::sync::Mutex<()>,
    self_weak: std::sync::OnceLock<Weak<Self>>,
}

struct CarrierInner {
    session: Option<Arc<RemoteHostSession>>,
    closed: bool,
    last_failure: Option<RemoteFailure>,
    last_capabilities: Vec<String>,
    health_handle: Option<tokio::task::JoinHandle<()>>,
}

impl RemoteTunnelCarrier {
    pub fn new(
        host_id: String,
        open: RemoteSessionOpener,
        call_timeout: Duration,
        #[allow(dead_code)]
    stream_control_timeout: Duration,
        health_interval: Duration,
        health_timeout: Duration,
    ) -> Arc<Self> {
        let carrier = Arc::new(RemoteTunnelCarrier {
            host_id,
            open,
            call_timeout,
            stream_control_timeout,
            health_interval,
            health_timeout,
            inner: Mutex::new(CarrierInner {
                session: None,
                closed: false,
                last_failure: None,
                last_capabilities: Vec::new(),
                health_handle: None,
            }),
            open_lock: tokio::sync::Mutex::new(()),
            self_weak: std::sync::OnceLock::new(),
        });
        let _ = carrier.self_weak.set(Arc::downgrade(&carrier));
        carrier
    }

    fn upgrade(&self) -> Arc<Self> {
        self.self_weak
            .get()
            .and_then(Weak::upgrade)
            .expect("RemoteTunnelCarrier used after Arc drop")
    }

    pub fn host_id(&self) -> &str {
        &self.host_id
    }

    pub fn session(&self) -> Option<Arc<RemoteHostSession>> {
        self.inner.lock().unwrap().session.clone()
    }

    pub fn is_closed(&self) -> bool {
        self.inner.lock().unwrap().closed
    }

    pub fn last_failure(&self) -> Option<RemoteFailure> {
        self.inner.lock().unwrap().last_failure.clone()
    }

    pub fn capabilities(&self) -> Vec<String> {
        self.inner.lock().unwrap().last_capabilities.clone()
    }

    /// Clears a terminal failure and reconnects now (after the user fixed
    /// the cause: signed in again, re-trusted the Host, or wants this device
    /// to take the connection back).
    pub fn reconnect(&self) {
        self.inner.lock().unwrap().last_failure = None;
        if let Some(session) = self.inner.lock().unwrap().session.take() {
            tokio::spawn(async move {
                session.close().await;
            });
        }
    }

    async fn ensure_session(&self) -> DshResult<Arc<RemoteHostSession>> {
        if self.is_closed() {
            return Err(DshError::Closed("remote carrier closed".into()));
        }
        if let Some(session) = self.session() {
            if !session.is_closed() {
                return Ok(session);
            }
        }
        // Serialize open attempts: hold the lock across the open so
        // concurrent callers share one connection attempt.
        let _guard = self.open_lock.lock().await;
        if let Some(session) = self.session() {
            if !session.is_closed() {
                return Ok(session);
            }
        }
        self.open_session().await
    }

    async fn open_session(&self) -> DshResult<Arc<RemoteHostSession>> {
        // A terminal failure (identity mismatch, replaced by another client,
        // signed out, ...) sticks until `reconnect`: never fight over the
        // connection or retry into a refused identity.
        if let Some(sticky) = self.last_failure() {
            if !sticky.retryable {
                return Err(to_dsh_exception(&sticky));
            }
        }
        let session = match (self.open)(self.last_failure().as_ref()).await {
            Ok(session) => session,
            Err(error) => {
                self.record_failure((*error.failure).clone());
                return Err(to_dsh_exception(&error.failure));
            }
        };
        if self.is_closed() {
            session.close().await;
            return Err(DshError::Closed("remote carrier closed".into()));
        }
        {
            let mut inner = self.inner.lock().unwrap();
            inner.session = Some(session.clone());
            inner.last_failure = None;
            inner.last_capabilities = session.capabilities.clone();
        }
        self.start_health(session.clone());
        Ok(session)
    }

    fn record_failure(&self, failure: RemoteFailure) {
        self.inner.lock().unwrap().last_failure = Some(failure);
    }

    fn start_health(&self, session: Arc<RemoteHostSession>) {
        let this = self.upgrade();
        let handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(this.health_interval);
            ticker.tick().await; // first tick fires immediately; skip it
            loop {
                ticker.tick().await;
                if this.is_closed() {
                    return;
                }
                if !matches!(this.session().as_ref(), Some(current) if Arc::ptr_eq(current, &session)) || session.is_closed() {
                    return;
                }
                if session.rpc.since_inbound() >= this.health_interval {
                    let _ = this.probe().await;
                }
            }
        });
        self.inner.lock().unwrap().health_handle = Some(handle);
    }

    /// Checks an established tunnel now.
    pub async fn probe(&self) -> bool {
        let Some(session) = self.session() else {
            return true;
        };
        self.check(&session, self.health_timeout).await
    }

    async fn check(&self, session: &Arc<RemoteHostSession>, timeout: Duration) -> bool {
        match session
            .rpc
            .call(
                "harness.transport.describe",
                Value::Object(Default::default()),
                Some(timeout),
            )
            .await
        {
            Ok(_) => true,
            Err(error) => {
                if !error.is_local || !matches!(self.session().as_ref(), Some(current) if Arc::ptr_eq(current, session)) {
                    return true; // a Host answer is a healthy channel
                }
                if error.code == "RATE_LIMITED" {
                    return true; // No RPC slot was available to send the probe.
                }
                self.record_failure(RemoteFailure::new(
                    "CONNECTION_FAILED",
                    format!("Health check failed: {}", error.message),
                    true,
                ));
                session.close().await;
                false
            }
        }
    }

    fn host_endpoint(&self, endpoint: &str, session: &RemoteHostSession) -> String {
        let relocation = match endpoint {
            "models/catalog" => Some(("0.2.3-alpha.4", "session/modelCatalog")),
            "models/initializeDefaultModel" => {
                Some(("0.2.3-alpha.4", "session/initializeDefaultModel"))
            }
            "officeKit/render" => Some(("0.2.2-rc.2", "officeToPdf/render")),
            "officeKit/generation" => Some(("0.2.2-rc.2", "officeToPdf/generation")),
            _ => None,
        };
        let Some((since, legacy)) = relocation else {
            return endpoint.to_string();
        };
        match &session.harness_version {
            Some(version) if compare_semver(version, since) >= 0 => endpoint.to_string(),
            _ => legacy.to_string(),
        }
    }

    async fn call_inner(
        &self,
        endpoint: &str,
        args: serde_json::Map<String, Value>,
        timeout: Option<Duration>,
    ) -> DshResult<RpcResult> {
        if !allows_endpoint(endpoint) || STREAM_ENDPOINTS.contains(&endpoint) {
            return Ok(RpcResult::Err(RemoteError {
                code: "METHOD_NOT_ALLOWED".into(),
                message: format!(
                    "The endpoint {endpoint} is not available over ds-harness-remote."
                ),
                details: json!({"endpoint": endpoint}).as_object().unwrap().clone(),
            }));
        }
        let session = self.ensure_session().await?;
        let endpoint = self.host_endpoint(endpoint, &session);
        let request = json!({
            "endpoint": endpoint,
            "payload": {"args": args},
        });
        let encoded = serde_json::to_vec(&request).unwrap();
        let response = if encoded.len() > DIRECT_REMOTE_CALL_BYTES {
            self.call_transferred(&session, &endpoint, encoded, timeout)
                .await?
        } else {
            match session
                .rpc
                .call(
                    "harness.remote.call",
                    request,
                    timeout.or(Some(self.call_timeout)),
                )
                .await
            {
                Ok(response) => response,
                Err(error) => {
                    if !error.is_local
                        && (error.code == "METHOD_NOT_ALLOWED"
                            || error.code == "gateway/invocation-unavailable")
                    {
                        return Ok(RpcResult::Err(fold_rpc_failure(&endpoint, error, true)));
                    }
                    if error.is_local
                        || error.code != "RESPONSE_TOO_LARGE"
                        || !session.supports_transfer()
                        || !can_replay(&endpoint, &args)
                    {
                        return Err(fold_rpc_failure_as_error(&endpoint, error, false));
                    }
                    self.call_transferred(&session, &endpoint, encoded, timeout)
                        .await?
                }
            }
        };
        parse_result(&endpoint, &response)
    }

    async fn call_transferred(
        &self,
        session: &Arc<RemoteHostSession>,
        endpoint: &str,
        encoded: Vec<u8>,
        timeout: Option<Duration>,
    ) -> DshResult<Value> {
        if !session.supports_transfer() {
            return Err(DshError::Transport {
                message: format!(
                    "{endpoint} needs a chunked transfer, which this Host does not support."
                ),
                cause: None,
            });
        }
        if encoded.len() > MAX_REMOTE_TRANSFER_BYTES {
            return Err(DshError::Transport {
                message: "The request exceeds the 288 MiB transfer limit.".into(),
                cause: None,
            });
        }
        let rpc = &session.rpc;
        let transfer_id = uuid_v7();
        let total_chunks = encoded.len().div_ceil(REMOTE_TRANSFER_CHUNK_BYTES);
        let budget = timeout.unwrap_or(self.call_timeout);
        let result = self
            .transfer_round_trip(rpc, &transfer_id, &encoded, total_chunks, budget)
            .await;
        // Cleanup: an open timeout can follow allocation on the Host. Closing
        // a missing UUID is harmless; keep cleanup on this request's original
        // connection.
        let cleanup_rpc = rpc.clone();
        let cleanup_id = transfer_id.clone();
        tokio::spawn(async move {
            let _ = cleanup_rpc
                .call(
                    "harness.remote.transfer.close",
                    json!({"transferId": cleanup_id}),
                    Some(Duration::from_secs(5)),
                )
                .await;
        });
        result
    }

    async fn transfer_round_trip(
        &self,
        rpc: &Arc<RemoteRpcClient>,
        transfer_id: &str,
        encoded: &[u8],
        total_chunks: usize,
        budget: Duration,
    ) -> DshResult<Value> {
        rpc.call(
            "harness.remote.transfer.open",
            json!({
                "transferId": transfer_id,
                "totalBytes": encoded.len(),
                "totalChunks": total_chunks,
            }),
            Some(budget),
        )
        .await
        .map_err(|e| fold_rpc_failure_as_error("harness.remote.transfer.open", e, false))?;
        for index in 0..total_chunks {
            let start = index * REMOTE_TRANSFER_CHUNK_BYTES;
            let end = (start + REMOTE_TRANSFER_CHUNK_BYTES).min(encoded.len());
            use base64::Engine;
            let data = base64::engine::general_purpose::STANDARD.encode(&encoded[start..end]);
            rpc.call(
                "harness.remote.transfer.chunk",
                json!({"transferId": transfer_id, "index": index, "data": data}),
                Some(budget),
            )
            .await
            .map_err(|e| fold_rpc_failure_as_error("harness.remote.transfer.chunk", e, false))?;
        }
        let committed = rpc
            .call(
                "harness.remote.transfer.commit",
                json!({"transferId": transfer_id}),
                Some(budget),
            )
            .await
            .map_err(|e| fold_rpc_failure_as_error("harness.remote.transfer.commit", e, false))?;
        let committed = as_map_or_empty(Some(&committed));
        if committed.get("kind").and_then(Value::as_str) == Some("inline") {
            return Ok(committed
                .get("response")
                .cloned()
                .unwrap_or(Value::Null));
        }
        let total_bytes = as_int(committed.get("totalBytes"));
        let response_chunks = as_int(committed.get("totalChunks"));
        if committed.get("kind").and_then(Value::as_str) != Some("chunked")
            || committed.get("transferId").and_then(Value::as_str) != Some(transfer_id)
            || !matches!(total_bytes, Some(b) if b > 0 && (b as usize) <= MAX_REMOTE_TRANSFER_BYTES)
            || response_chunks
                != total_bytes.map(|b| (b as usize).div_ceil(REMOTE_TRANSFER_CHUNK_BYTES) as i64)
        {
            return Err(DshError::Protocol(
                "invalid remote transfer descriptor".into(),
            ));
        }
        let total_bytes = total_bytes.unwrap() as usize;
        let response_chunks = response_chunks.unwrap() as usize;
        let mut out: Vec<u8> = Vec::with_capacity(total_bytes);
        for index in 0..response_chunks {
            let chunk = rpc
                .call(
                    "harness.remote.transfer.read",
                    json!({"transferId": transfer_id, "index": index}),
                    Some(budget),
                )
                .await
                .map_err(|e| fold_rpc_failure_as_error("harness.remote.transfer.read", e, false))?;
            let chunk = as_map_or_empty(Some(&chunk));
            let Some(text) = chunk.get("data").and_then(Value::as_str) else {
                return Err(DshError::Protocol(
                    "out-of-order remote transfer chunk".into(),
                ));
            };
            if chunk.get("transferId").and_then(Value::as_str) != Some(transfer_id)
                || chunk.get("index").and_then(Value::as_i64) != Some(index as i64)
            {
                return Err(DshError::Protocol(
                    "out-of-order remote transfer chunk".into(),
                ));
            }
            let Ok(bytes) = ({
                use base64::Engine;
                base64::engine::general_purpose::STANDARD.decode(text)
            }) else {
                return Err(DshError::Protocol(
                    "malformed remote transfer chunk".into(),
                ));
            };
            let remaining = total_bytes - index * REMOTE_TRANSFER_CHUNK_BYTES;
            let expected = remaining.min(REMOTE_TRANSFER_CHUNK_BYTES);
            if bytes.len() != expected || !is_canonical_standard_base64(text, bytes.len()) {
                return Err(DshError::Protocol(
                    "non-canonical remote transfer chunk".into(),
                ));
            }
            out.extend_from_slice(&bytes);
        }
        let text = std::str::from_utf8(&out)
            .map_err(|_| DshError::Protocol("remote transfer is not JSON".into()))?;
        serde_json::from_str(text)
            .map_err(|_| DshError::Protocol("remote transfer is not JSON".into()))
    }

    async fn close_session(&self, session: &Arc<RemoteHostSession>) {
        {
            let mut inner = self.inner.lock().unwrap();
            if inner.session.as_ref().is_some_and(|current| Arc::ptr_eq(current, session)) {
                inner.session = None;
            }
            if let Some(handle) = inner.health_handle.take() {
                handle.abort();
            }
        }
        session.close().await;
    }
}

fn to_dsh_exception(failure: &RemoteFailure) -> DshError {
    if failure.retryable {
        DshError::Transport {
            message: format!("{}: {}", failure.code, failure.message),
            cause: None,
        }
    } else {
        DshError::CarrierRefused {
            code: failure.code.clone(),
            message: failure.message.clone(),
        }
    }
}

fn service_details(error: &serde_json::Map<String, Value>) -> serde_json::Map<String, Value> {
    let mut details = as_map_or_empty(error.get("details")).clone();
    if error.get("code").and_then(Value::as_str) == Some("METHOD_NOT_ALLOWED")
        && details.get("remote") == Some(&Value::Bool(true))
    {
        details.remove("remote");
    }
    details
}

/// Host refusals become `{ok: false}`; local deadline/loss become
/// [`DshError::Transport`] (the call's outcome is unknown: do not blindly
/// retry mutations).
fn fold_rpc_failure(endpoint: &str, error: RemoteRpcException, direct: bool) -> RemoteError {
    let mut details = match &error.details {
        Some(Value::Object(map)) => map.clone(),
        _ => serde_json::Map::new(),
    };
    let indirect_refusal = !direct
        && (error.code == "METHOD_NOT_ALLOWED" || error.code == "gateway/invocation-unavailable");
    if direct && error.code == "METHOD_NOT_ALLOWED" {
        details.insert("endpoint".into(), Value::String(endpoint.into()));
    }
    if indirect_refusal {
        details.remove("endpoint");
    }
    details.insert("remote".into(), Value::Bool(true));
    if error.retryable {
        details.insert("retryable".into(), Value::Bool(true));
    }
    RemoteError {
        code: error.code,
        message: error.message,
        details,
    }
}

fn fold_rpc_failure_as_error(endpoint: &str, error: RemoteRpcException, direct: bool) -> DshError {
    if error.is_local && error.code != "FRAME_TOO_LARGE" && error.code != "RATE_LIMITED" {
        return DshError::Transport {
            message: if error.code == "RPC_TIMEOUT" {
                format!("{endpoint} timed out over the remote tunnel")
            } else {
                format!("remote connection lost during {endpoint}: {}", error.message)
            },
            cause: None,
        };
    }
    DshError::Remote(fold_rpc_failure(endpoint, error, direct))
}

fn parse_result(endpoint: &str, response: &Value) -> DshResult<RpcResult> {
    let Some(map) = as_map(response) else {
        return Err(DshError::Protocol(format!(
            "{endpoint}: invalid remote Gateway result"
        )));
    };
    if map.get("ok") == Some(&Value::Bool(true)) {
        return Ok(RpcResult::Ok(map.get("value").cloned()));
    }
    let Some(error) = map.get("error").and_then(|v| match v {
        Value::Object(m) => Some(m),
        _ => None,
    }) else {
        return Err(DshError::Protocol(format!(
            "{endpoint}: invalid remote Gateway failure"
        )));
    };
    if map.get("ok") == Some(&Value::Bool(false))
        && error.get("code").and_then(Value::as_str).is_some()
        && error.get("message").and_then(Value::as_str).is_some()
    {
        return Ok(RpcResult::Err(RemoteError {
            code: error.get("code").unwrap().as_str().unwrap().to_string(),
            message: error.get("message").unwrap().as_str().unwrap().to_string(),
            details: service_details(error),
        }));
    }
    Err(DshError::Protocol(format!(
        "{endpoint}: invalid remote Gateway failure"
    )))
}

fn compare_semver(a: &str, b: &str) -> i32 {
    let parse = |v: &str| -> Vec<i64> {
        v.split('.')
            .map(|part| part.split('-').next().unwrap_or("0").parse().unwrap_or(0))
            .collect()
    };
    let (a, b) = (parse(a), parse(b));
    for i in 0..a.len().max(b.len()) {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        if x != y {
            return if x < y { -1 } else { 1 };
        }
    }
    0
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
    let actual = (len / 4) * 3 - pad;
    if actual != decoded_length {
        return false;
    }
    let data_end = len - pad;
    let bytes = value.as_bytes();
    for &b in &bytes[..data_end] {
        if !b.is_ascii_alphanumeric() && b != b'+' && b != b'/' {
            return false;
        }
    }
    if pad == 2 && (value_byte_value(bytes[data_end - 1]) & 0x0f) != 0 {
        return false;
    }
    if pad == 1 && (value_byte_value(bytes[data_end - 1]) & 0x03) != 0 {
        return false;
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

fn can_replay(endpoint: &str, args: &serde_json::Map<String, Value>) -> bool {
    if endpoint == "dsbot/call" {
        let operation = args.get("endpoint").and_then(Value::as_str).unwrap_or("");
        if operation == "memory-view"
            && args
                .get("payload")
                .and_then(Value::as_object)
                .and_then(|p| p.get("regenerate"))
                == Some(&Value::Bool(true))
        {
            return false;
        }
        return BOT_READS.contains(&operation);
    }
    REPLAYABLE_READS.contains(&endpoint)
}

pub fn allows_endpoint(endpoint: &str) -> bool {
    HARNESS_REMOTE_ALLOWLIST.contains(&endpoint)
}

pub const STREAM_ENDPOINTS: [&str; 24] = [
    "$events",
    "agentBackends/watch",
    "claudeCodeMods/watchBand",
    "connectorAccounts/watch",
    "connectors/watchServers",
    "deviceHub/presence",
    "dsbot/feed",
    "hostTerminal/follow",
    "hostTerminal/retain",
    "job/follow",
    "job/list",
    "mcpManager/watch",
    "officeKit/generation",
    "officeToPdf/generation",
    "remoteAccess/follow",
    "session/control",
    "session/follow",
    "sessionAutoResume/watch",
    "speech/follow",
    "terminal/follow",
    "terminal/retain",
    "userQuestions/attachWait",
    "workspace/follow",
    "workspaceFiles/changes",
];

const REPLAYABLE_READS: [&str; 38] = [
    "agentBackends/image",
    "agentPresets/list",
    "agentPresets/read",
    "commands/list",
    "connectors/scanImports",
    "credentials/describe",
    "directoryPicker/list",
    "fileReferences/list",
    "llm/listConfigurableProviders",
    "llm/listProviders",
    "messageFeedback/list",
    "permissionPresets/catalog",
    "pluginInventory/list",
    "pluginManager/listBundles",
    "pluginManager/listPlugins",
    "schedule/list",
    "schedule/catalog",
    "schedule/history",
    "session/attachment",
    "session/list",
    "session/page",
    "session/projections",
    "session/search",
    "session/modelCatalog",
    "models/catalog",
    "sessionReferenceResolver/candidates",
    "settings/describe",
    "skills/list",
    "speech/catalog",
    "subagents/list",
    "workspaceFiles/list",
    "workspaceFiles/stat",
    "workspaceFiles/read",
    "workspaceFiles/readBytes",
    "workspaceFiles/readAll",
    "workspaceFiles/readRelated",
    "officeKit/render",
    "officeToPdf/render",
];

const BOT_READS: [&str; 33] = [
    "image",
    "markdown-image",
    "file-download",
    "file-text",
    "avatar",
    "avatar-library",
    "background-picture",
    "usage",
    "usage-summary",
    "chat",
    "room-chat",
    "earlier",
    "exchange",
    "exchange-text",
    "group-rows",
    "group-search",
    "group-relay-replies",
    "room-progress",
    "agent-chat",
    "bot-task-read",
    "browser-frame",
    "memory-view",
    "memory-history",
    "diagnostics",
    "diagnostics-log",
    "models",
    "presets",
    "providers",
    "schedules",
    "folders",
    "folder-list",
    "notices",
    "hello",
];

pub const HARNESS_REMOTE_ALLOWLIST: [&str; 152] = [
    "$events",
    "$events/result",
    "agentBackends/call",
    "agentBackends/image",
    "agentBackends/watch",
    "agentPresets/list",
    "agentPresets/read",
    "agentPresets/select",
    "agentTeams/setEnabled",
    "claudeCodeMods/pressBand",
    "claudeCodeMods/watchBand",
    "commands/execute",
    "commands/list",
    "connectorAccounts/cancel",
    "connectorAccounts/start",
    "connectorAccounts/watch",
    "connectors/importServers",
    "connectors/removeServer",
    "connectors/saveServer",
    "connectors/scanImports",
    "connectors/setServerEnabled",
    "connectors/watchServers",
    "cotTranslation/limits",
    "cotTranslation/translate",
    "credentials/describe",
    "credentials/set",
    "credentials/unset",
    "deviceHub/list",
    "deviceHub/presence",
    "deviceHub/requestLogout",
    "directoryPicker/createDirectory",
    "directoryPicker/list",
    "dsbot/call",
    "dsbot/feed",
    "fileReferences/list",
    "fileUploads/upload",
    "goals/clear",
    "goals/complete",
    "goals/create",
    "goals/edit",
    "goals/get",
    "goals/pause",
    "goals/resume",
    "hostTerminal/capabilities",
    "hostTerminal/close",
    "hostTerminal/create",
    "hostTerminal/environment",
    "hostTerminal/follow",
    "hostTerminal/list",
    "hostTerminal/rename",
    "hostTerminal/resize",
    "hostTerminal/retain",
    "hostTerminal/write",
    "job/follow",
    "job/kill",
    "job/list",
    "llm/discoverModels",
    "llm/listConfigurableProviders",
    "llm/listProviders",
    "mcpManager/probe",
    "mcpManager/restart",
    "mcpManager/watch",
    "messageFeedback/delete",
    "messageFeedback/list",
    "messageFeedback/put",
    "models/catalog",
    "models/initializeDefaultModel",
    "officeKit/generation",
    "officeKit/render",
    "officeToPdf/generation",
    "officeToPdf/render",
    "permissionPresets/catalog",
    "pluginInventory/list",
    "pluginManager/installBundle",
    "pluginManager/listBundles",
    "pluginManager/listPlugins",
    "pluginManager/setBundleEnabled",
    "pluginManager/setPluginEnabled",
    "remoteAccess/follow",
    "schedule/catalog",
    "schedule/delete",
    "schedule/edit",
    "schedule/history",
    "schedule/list",
    "schedule/run",
    "schedule/update",
    "session/canOpenWorkspacePath",
    "session/cancel",
    "session/create",
    "session/list",
    "session/control",
    "session/follow",
    "session/fork",
    "session/initializeDefaultModel",
    "session/modelCatalog",
    "session/page",
    "session/prompt",
    "session/projections",
    "session/rename",
    "session/search",
    "session/selectModel",
    "session/updateQueue",
    "session/workspacePathApplications",
    "session/attachment",
    "sessionAutoResume/decide",
    "sessionAutoResume/watch",
    "sessionReferenceResolver/candidates",
    "settings/describe",
    "settings/mutate",
    "settings/replace",
    "settings/update",
    "skills/list",
    "speech/cancelPreparation",
    "speech/catalog",
    "speech/configure",
    "speech/follow",
    "speech/prepare",
    "speech/transcribe",
    "subagents/interruptByParent",
    "subagents/interruptByUser",
    "subagents/list",
    "subagents/prompt",
    "terminal/close",
    "terminal/create",
    "terminal/environment",
    "terminal/follow",
    "terminal/list",
    "terminal/rename",
    "terminal/resize",
    "terminal/retain",
    "terminal/shells",
    "terminal/write",
    "userQuestions/answer",
    "userQuestions/attachWait",
    "workspace/archiveSession",
    "workspace/create",
    "workspace/delete",
    "workspace/follow",
    "workspace/initializeDefault",
    "workspace/insertBefore",
    "workspace/insertSessionBefore",
    "workspace/pinSession",
    "workspace/rename",
    "workspace/unarchiveSession",
    "workspace/unpinSession",
    "workspaceFiles/changes",
    "workspaceFiles/list",
    "workspaceFiles/read",
    "workspaceFiles/readAll",
    "workspaceFiles/readBytes",
    "workspaceFiles/readRelated",
    "workspaceFiles/stat",
];

#[async_trait::async_trait]
impl Carrier for RemoteTunnelCarrier {
    fn kind(&self) -> &str {
        "remote-relay"
    }

    fn host_version(&self) -> Option<String> {
        self.inner
            .lock()
            .unwrap()
            .session
            .as_ref()
            .filter(|s| !s.is_closed())
            .and_then(|s| s.harness_version.clone())
    }

    fn supports_uplink(&self) -> bool {
        false
    }

    fn allows_endpoint(&self, endpoint: &str) -> bool {
        allows_endpoint(endpoint)
    }

    fn peer_capabilities(&self) -> Option<std::collections::HashSet<String>> {
        let caps = self.inner.lock().unwrap().last_capabilities.clone();
        if caps.is_empty() {
            None
        } else {
            Some(caps.into_iter().collect())
        }
    }

    async fn call(
        &self,
        endpoint: &str,
        args: serde_json::Map<String, Value>,
        timeout: Option<Duration>,
    ) -> DshResult<RpcResult> {
        self.call_inner(endpoint, args, timeout).await
    }

    async fn open_link(&self, _options: &MuxOptions) -> DshResult<Arc<dyn MuxLink>> {
        let session = self.ensure_session().await?;
        Ok(Arc::new(TunnelLink::new(self.upgrade(), session)))
    }

    async fn close(&self) {
        if self.is_closed() {
            return;
        }
        self.inner.lock().unwrap().closed = true;
        if let Some(handle) = self.inner.lock().unwrap().health_handle.take() {
            handle.abort();
        }
        let session = self.inner.lock().unwrap().session.take();
        if let Some(session) = session {
            session.close().await;
        }
    }
}

/// One secure connection seen as a mux link.
struct TunnelLink {
    carrier: Arc<RemoteTunnelCarrier>,
    session: Arc<RemoteHostSession>,
    inner: Arc<LinkInner>,
}

struct LinkInner {
    streams: Arc<Mutex<HashSet<String>>>,
    closed: AtomicBool,
    on_frame: Mutex<Option<FrameHandler>>,
    on_lost: Mutex<Option<LossHandler>>,
}

impl TunnelLink {
    fn new(carrier: Arc<RemoteTunnelCarrier>, session: Arc<RemoteHostSession>) -> Self {
        TunnelLink {
            carrier,
            session,
            inner: Arc::new(LinkInner {
                streams: Arc::new(Mutex::new(HashSet::new())),
                closed: AtomicBool::new(false),
                on_frame: Mutex::new(None),
                on_lost: Mutex::new(None),
            }),
        }
    }

    fn lose(&self, failure: DshError, cause: Option<DshError>) {
        if self.inner.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Some(handler) = self.inner.on_lost.lock().unwrap().clone() {
            handler(failure, cause);
        }
    }

    fn emit(&self, frame: Value) {
        if self.inner.closed.load(Ordering::SeqCst) {
            return;
        }
        if let Some(handler) = self.inner.on_frame.lock().unwrap().as_ref() {
            handler(frame);
        }
    }

    fn close_remote(&self, stream_id: &str) {
        if self.session.rpc.is_closed() {
            return;
        }
        let rpc = self.session.rpc.clone();
        let stream_id = stream_id.to_string();
        tokio::spawn(async move {
            let _ = rpc
                .call(
                    "harness.remote.stream.close",
                    json!({"streamId": stream_id}),
                    Some(Duration::from_secs(15)),
                )
                .await;
        });
    }

    async fn read_frame(&self, stream_id: &str, data: &Value) -> DshResult<Value> {
        let Some(descriptor) = data.get("transfer").and_then(Value::as_object) else {
            return Err(DshError::Protocol(
                "Unnegotiated or ambiguous remote stream transfer".into(),
            ));
        };
        let Some(id) = descriptor.get("transferId").and_then(Value::as_str) else {
            return Err(DshError::Protocol(
                "Unnegotiated or ambiguous remote stream transfer".into(),
            ));
        };
        if !self.session.supports_stream_transfer()
            || data.get("value").is_some()
            || !is_uuid(id)
        {
            return Err(DshError::Protocol(
                "Unnegotiated or ambiguous remote stream transfer".into(),
            ));
        }
        let Some(bytes) = as_int(descriptor.get("totalBytes")) else {
            return Err(DshError::Protocol(
                "Invalid remote stream transfer descriptor".into(),
            ));
        };
        let Some(chunks) = as_int(descriptor.get("totalChunks")) else {
            return Err(DshError::Protocol(
                "Invalid remote stream transfer descriptor".into(),
            ));
        };
        if descriptor.get("kind").and_then(Value::as_str) != Some("chunked")
            || bytes <= 0
            || (bytes as usize) > MAX_REMOTE_TRANSFER_BYTES
            || chunks != ((bytes as usize).div_ceil(REMOTE_TRANSFER_CHUNK_BYTES) as i64)
        {
            return Err(DshError::Protocol(
                "Invalid remote stream transfer descriptor".into(),
            ));
        }
        let started = Instant::now();
        let mut out: Vec<u8> = Vec::with_capacity(bytes as usize);
        for index in 0..chunks as usize {
            if self.inner.closed.load(Ordering::SeqCst)
                || !self.inner.streams.lock().unwrap().contains(stream_id)
            {
                return Err(DshError::Closed("Stream cancelled".into()));
            }
            let remaining = self.carrier.call_timeout.saturating_sub(started.elapsed());
            if remaining.is_zero() {
                return Err(DshError::Protocol(
                    "Remote stream transfer timed out".into(),
                ));
            }
            let chunk = self
                .session
                .rpc
                .call(
                    "harness.remote.transfer.read",
                    json!({"transferId": id, "index": index}),
                    Some(remaining),
                )
                .await
                .map_err(|e| fold_rpc_failure_as_error("harness.remote.transfer.read", e, false))?;
            let chunk = as_map_or_empty(Some(&chunk));
            let Some(text) = chunk.get("data").and_then(Value::as_str) else {
                return Err(DshError::Protocol(
                    "Out-of-order remote stream transfer".into(),
                ));
            };
            if chunk.get("transferId").and_then(Value::as_str) != Some(id)
                || chunk.get("index").and_then(Value::as_i64) != Some(index as i64)
            {
                return Err(DshError::Protocol(
                    "Out-of-order remote stream transfer".into(),
                ));
            }
            let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(text) else {
                return Err(DshError::Protocol(
                    "Invalid remote stream transfer chunk".into(),
                ));
            };
            let remaining_bytes = bytes as usize - index * REMOTE_TRANSFER_CHUNK_BYTES;
            let expected = remaining_bytes.min(REMOTE_TRANSFER_CHUNK_BYTES);
            if decoded.len() != expected || !is_canonical_standard_base64(text, decoded.len()) {
                return Err(DshError::Protocol(
                    "Invalid remote stream transfer chunk".into(),
                ));
            }
            out.extend_from_slice(&decoded);
        }
        let frame: Value = serde_json::from_slice(&out)
            .map_err(|_| DshError::Protocol("Invalid transferred remote stream frame".into()))?;
        let Some(frame) = as_map(&frame) else {
            return Err(DshError::Protocol(
                "Invalid transferred remote stream frame".into(),
            ));
        };
        if frame.get("streamId").and_then(Value::as_str) != Some(stream_id)
            || frame.get("hasValue") != Some(&Value::Bool(true))
            || frame.contains_key("transfer")
        {
            return Err(DshError::Protocol(
                "Invalid transferred remote stream frame".into(),
            ));
        }
        Ok(Value::Object(frame.clone()))
    }

    async fn on_event(&self, event: RemoteEvent) {
        if self.inner.closed.load(Ordering::SeqCst) {
            return;
        }
        let Some(data) = as_map(&event.data) else {
            return;
        };
        let Some(stream_id) = as_string(data.get("streamId")) else {
            return;
        };
        if !self.inner.streams.lock().unwrap().contains(stream_id) {
            return;
        }
        match event.event.as_str() {
            "harness.remote.frame" => {
                if data.get("hasValue") != Some(&Value::Bool(true)) {
                    return;
                }
                let frame = if data.contains_key("transfer") {
                    match self.read_frame(stream_id, &event.data).await {
                        Ok(frame) => frame,
                        Err(error) => {
                            self.inner.streams.lock().unwrap().remove(stream_id);
                            self.close_remote(stream_id);
                            self.emit(json!({
                                "type": "error",
                                "streamId": stream_id,
                                "error": {
                                    "code": "INVALID_MESSAGE",
                                    "message": format!("Remote stream transfer failed: {error}"),
                                    "details": {},
                                }
                            }));
                            return;
                        }
                    }
                } else {
                    event.data.clone()
                };
                if self.inner.closed.load(Ordering::SeqCst)
                    || !self.inner.streams.lock().unwrap().contains(stream_id)
                {
                    return;
                }
                let value = as_map(&frame)
                    .and_then(|m| m.get("value").cloned())
                    .unwrap_or(Value::Null);
                self.emit(json!({
                    "type": "item",
                    "streamId": stream_id,
                    "value": value,
                }));
            }
            "harness.remote.stream.closed" => {
                self.inner.streams.lock().unwrap().remove(stream_id);
                match data.get("reason").and_then(Value::as_str) {
                    Some("failed") => {
                        let failure = as_map_or_empty(data.get("failure"));
                        self.emit(json!({
                            "type": "error",
                            "streamId": stream_id,
                            "error": {
                                "code": as_string(failure.get("code")).unwrap_or("internal"),
                                "message": as_string(failure.get("message"))
                                    .unwrap_or("The remote Harness stream failed."),
                                "details": service_details(failure),
                            }
                        }));
                    }
                    Some("peer-disconnected") => {
                        self.lose(
                            DshError::CarrierLost("remote Host disconnected the stream".into()),
                            None,
                        );
                    }
                    _ => {
                        self.emit(json!({"type": "end", "streamId": stream_id}));
                    }
                }
            }
            _ => {}
        }
    }
}

fn is_uuid(value: &str) -> bool {
    let parts: Vec<&str> = value.split('-').collect();
    parts.len() == 5
        && parts[0].len() == 8
        && parts[1].len() == 4
        && parts[2].len() == 4
        && parts[3].len() == 4
        && parts[4].len() == 12
        && value.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
}

#[async_trait::async_trait]
impl MuxLink for TunnelLink {
    fn start(&self, on_frame: FrameHandler, on_lost: LossHandler) {
        *self.inner.on_frame.lock().unwrap() = Some(on_frame);
        *self.inner.on_lost.lock().unwrap() = Some(on_lost);
        let inner = self.inner.clone();
        let carrier = self.carrier.clone();
        let session = self.session.clone();
        let mut events = session.rpc.events();
        tokio::spawn(async move {
            while let Ok(event) = events.recv().await {
                let link = TunnelLink {
                    carrier: carrier.clone(),
                    session: session.clone(),
                    inner: inner.clone(),
                };
                link.on_event(event).await;
            }
        });
        let rpc = self.session.rpc.clone();
        let inner = self.inner.clone();
        tokio::spawn(async move {
            let reason = rpc.done().await;
            if inner.closed.swap(true, Ordering::SeqCst) {
                return;
            }
            if let Some(handler) = inner.on_lost.lock().unwrap().clone() {
                handler(
                    DshError::CarrierLost(format!(
                        "remote connection closed ({}): {}",
                        reason.code, reason.message
                    )),
                    if reason.code == "CLIENT_CLOSED" {
                        None
                    } else {
                        Some(DshError::Transport {
                            message: format!("{}: {}", reason.code, reason.message),
                            cause: None,
                        })
                    },
                );
            }
        });
    }

    fn open(&self, stream_id: &str, endpoint: &str, payload: &Value) {
        if self.inner.closed.load(Ordering::SeqCst) {
            return;
        }
        if !STREAM_ENDPOINTS.contains(&endpoint) || !allows_endpoint(endpoint) {
            self.emit(json!({
                "type": "error",
                "streamId": stream_id,
                "error": {
                    "code": "METHOD_NOT_ALLOWED",
                    "message": format!("The stream {endpoint} is not available over ds-harness-remote."),
                    "details": {"endpoint": endpoint},
                }
            }));
            return;
        }
        self.inner.streams.lock().unwrap().insert(stream_id.to_string());
        let endpoint = self.carrier.host_endpoint(endpoint, &self.session);
        let rpc = self.session.rpc.clone();
        let stream_id = stream_id.to_string();
        let mut request = serde_json::Map::new();
        request.insert("streamId".into(), Value::String(stream_id.clone()));
        request.insert("endpoint".into(), Value::String(endpoint.clone()));
        request.insert("payload".into(), payload.clone());
        if self.session.supports_stream_transfer() {
            request.insert("transferFrames".into(), Value::Bool(true));
        }
        let streams = self.inner.streams.clone();
        tokio::spawn(async move {
            if let Err(error) = rpc
                .call(
                    "harness.remote.stream.open",
                    Value::Object(request),
                    Some(Duration::from_secs(15)),
                )
                .await
            {
                if error.is_transport_closed() {
                    return; // link loss reports it
                }
                // The Host registers the stream before answering: release the slot.
                streams.lock().unwrap().remove(&stream_id);
                let _ = error;
            }
        });
    }

    fn send_item(&self, _stream_id: &str, _value: &Value) {
        // ds-harness-remote streams have no uplink.
        panic!("ds-harness-remote streams have no uplink");
    }

    fn end_uplink(&self, _stream_id: &str) {
        panic!("ds-harness-remote streams have no uplink");
    }

    fn cancel(&self, stream_id: &str) {
        if self.inner.streams.lock().unwrap().remove(stream_id) {
            self.close_remote(stream_id);
        }
    }

    async fn close(&self, _code: u16, _reason: &str) {
        if self.inner.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        self.carrier.close_session(&self.session).await;
    }
}
