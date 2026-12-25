//! Typed failures raised by the client, ported from `errors.dart`.
//!
//! Callers usually only need two questions answered:
//! * is it a Host decision ([`DshError::Remote`], carries the Host `code`), or
//! * is it the pipe ([`DshError::Http`], [`DshError::Transport`],
//!   [`DshError::CarrierLost`]), which a retry or a re-login may fix.

use serde_json::Value;
use std::fmt;

/// The Host answered with `{ok: false, error: {code, message, details}}`, or a
/// logical stream ended with an `error` frame.
#[derive(Debug, Clone, PartialEq)]
pub struct RemoteError {
    pub code: String,
    pub message: String,
    pub details: serde_json::Map<String, Value>,
}

impl RemoteError {
    pub fn from_json(json: Option<&Value>) -> Self {
        let map = json.and_then(as_map);
        RemoteError {
            code: map
                .and_then(|m| m.get("code"))
                .and_then(as_str)
                .unwrap_or("unknown")
                .to_string(),
            message: map
                .and_then(|m| m.get("message"))
                .and_then(as_str)
                .unwrap_or("Host returned an error without a message")
                .to_string(),
            details: map
                .and_then(|m| m.get("details"))
                .and_then(as_map)
                .cloned()
                .unwrap_or_default(),
        }
    }

    /// Dispatch failures owned by the Gateway rather than a business service.
    pub fn is_gateway_error(&self) -> bool {
        self.code.starts_with("gateway/")
    }
}

impl fmt::Display for RemoteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DshRemoteException({}): {}", self.code, self.message)
    }
}

impl std::error::Error for RemoteError {}

fn as_map(v: &Value) -> Option<&serde_json::Map<String, Value>> {
    match v {
        Value::Object(m) => Some(m),
        _ => None,
    }
}

fn as_str(v: &Value) -> Option<&str> {
    match v {
        Value::String(s) => Some(s),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum DshError {
    /// Host decision: `{ok: false, error: {code, message, details}}`.
    #[error("{0}")]
    Remote(#[from] RemoteError),

    /// The HTTP carrier rejected the request before RPC dispatch.
    /// 401 = cookie missing/expired or bound to another authority (log in
    /// again); 403 = Host/Origin trust fence; 404 = unclaimed endpoint;
    /// 415 = non-JSON body.
    #[error("DshHttpException({status_code}): {message}")]
    Http {
        status_code: u16,
        message: String,
        body: String,
    },

    /// Socket, DNS, TLS or timeout failure: the Host may simply be down.
    /// `cause` keeps the underlying error's message for diagnostics.
    #[error("DshTransportException: {message}")]
    Transport { message: String, cause: Option<String> },

    /// The Host sent something this client cannot interpret (bad envelope,
    /// rpcId mismatch, ...).
    #[error("DshProtocolException: {0}")]
    Protocol(String),

    /// The physical WebSocket carrying a logical stream went away. Retryable:
    /// reopen the stream once the mux reports `connected` again.
    #[error("DshCarrierLostException: {0}")]
    CarrierLost(String),

    /// The carrier refused the connection for a reason that retrying cannot
    /// fix without user action: expired account, pinned peer identity that
    /// changed, connection taken over, incompatible Host. The mux stops
    /// reconnecting (`unauthorized`) like on HTTP 401/403.
    #[error("DshCarrierRefusedException({code}): {message}")]
    CarrierRefused { code: String, message: String },

    /// The client (or stream) was closed by the caller.
    #[error("DshClosedException: {0}")]
    Closed(String),
}

pub type DshResult<T> = Result<T, DshError>;

impl DshError {
    pub fn is_unauthorized(&self) -> bool {
        matches!(self, DshError::Http { status_code: 401, .. })
    }
    pub fn is_forbidden(&self) -> bool {
        matches!(self, DshError::Http { status_code: 403, .. })
    }
}

impl From<reqwest::Error> for DshError {
    fn from(e: reqwest::Error) -> Self {
        DshError::Transport {
            message: e.to_string(),
            cause: Some(e.to_string()),
        }
    }
}

impl From<tokio_tungstenite::tungstenite::Error> for DshError {
    fn from(e: tokio_tungstenite::tungstenite::Error) -> Self {
        DshError::Transport {
            message: e.to_string(),
            cause: Some(e.to_string()),
        }
    }
}
