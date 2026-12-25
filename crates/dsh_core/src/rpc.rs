//! Unary Typert Remote calls: `endpoint` + named wire `args`.
//!
//! Wire semantics (0.2.0-rc.2), independent of the carrier:
//! * `endpoint` is `<namespace>/<method>` (`$events/result` keeps a literal `$`);
//! * `args` uses the descriptor's wire parameter names, exactly (unknown or
//!   missing keys fail with `gateway/arguments-invalid`);
//! * the result is `{ok: true, value?}` or
//!   `{ok: false, error: {code, message, details}}`.
//!
//! The default [`HttpCarrier`] sends `POST /api/<endpoint>` with a
//! `client-request` envelope; other carriers tunnel the same pair.

use crate::carrier::Carrier;
use crate::error::{DshError, DshResult};
use serde_json::Value;
use std::sync::Arc;

/// Outcome of one unary call; [`DshRpc::call`] unwraps it.
#[derive(Debug, Clone, PartialEq)]
pub enum RpcResult {
    /// Decoded JSON value; `None` for void results (`{"ok":true}`).
    Ok(Option<Value>),
    Err(crate::error::RemoteError),
}

/// Throws [`DshError::Protocol`] unless [endpoint] is a well-formed Remote
/// endpoint (`[A-Za-z0-9_$.-]` segments, no `.`/`..`).
pub fn check_remote_endpoint(endpoint: &str) -> DshResult<()> {
    let segments: Vec<&str> = endpoint.split('/').collect();
    if segments.is_empty()
        || segments.iter().any(|s| {
            s.is_empty()
                || *s == "."
                || *s == ".."
                || !s
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '$' | '.' | '-'))
        })
    {
        return Err(DshError::Protocol(format!(
            "invalid Remote endpoint: {endpoint:?}"
        )));
    }
    Ok(())
}

#[derive(Clone)]
pub struct DshRpc {
    carrier: Arc<dyn Carrier>,
}

impl DshRpc {
    pub fn new(carrier: Arc<dyn Carrier>) -> Self {
        DshRpc { carrier }
    }

    /// Calls [endpoint] with named wire [args] and returns the success value.
    ///
    /// Throws [`DshError::Remote`] for `ok: false`, [`DshError::Http`] for
    /// HTTP carrier refusals, [`DshError::Transport`] for network failures,
    /// [`DshError::Protocol`] for malformed responses and
    /// [`DshError::CarrierRefused`] when the carrier needs user action.
    pub async fn call(
        &self,
        endpoint: &str,
        args: serde_json::Map<String, Value>,
        timeout: Option<std::time::Duration>,
    ) -> DshResult<Option<Value>> {
        match self.call_result(endpoint, args, timeout).await? {
            RpcResult::Ok(value) => Ok(value),
            RpcResult::Err(error) => Err(DshError::Remote(error)),
        }
    }

    /// Like [`call`](Self::call) but returns Host failures as
    /// [`RpcResult::Err`] instead of throwing.
    pub async fn call_result(
        &self,
        endpoint: &str,
        args: serde_json::Map<String, Value>,
        timeout: Option<std::time::Duration>,
    ) -> DshResult<RpcResult> {
        check_remote_endpoint(endpoint)?;
        self.carrier.call(endpoint, args, timeout).await
    }
}

/// Shared HTTP envelope contract. Call after the legacy incoming tracer so
/// tracer mutations and exceptions retain their original ordering.
pub fn read_rpc_envelope(
    decoded: Option<&serde_json::Map<String, Value>>,
    rpc_id: &str,
    endpoint: &str,
) -> DshResult<RpcResult> {
    let Some(decoded) = decoded else {
        return Err(DshError::Protocol(format!(
            "{endpoint}: invalid server-response envelope"
        )));
    };
    if crate::json::as_string(decoded.get("type")) != Some("server-response") {
        return Err(DshError::Protocol(format!(
            "{endpoint}: invalid server-response envelope"
        )));
    }
    let result = decoded
        .get("result")
        .and_then(crate::json::as_map)
        .ok_or_else(|| DshError::Protocol(format!("{endpoint}: server-response without result")))?;
    if crate::json::as_bool(result.get("ok")) == Some(true) {
        // The Dart original compares the envelope-level `rpcId`; the result
        // object itself carries no id. Compare against the outer envelope.
        let echoed = crate::json::as_string(decoded.get("rpcId"));
        if echoed != Some(rpc_id) {
            return Err(DshError::Protocol(format!(
                "{endpoint}: rpcId mismatch (sent {rpc_id}, got {})",
                echoed.unwrap_or("<none>")
            )));
        }
        return Ok(RpcResult::Ok(result.get("value").cloned()));
    }
    // Gateway validation failures may echo `invalid-request` instead of rpcId.
    if crate::json::as_bool(result.get("ok")) == Some(false) {
        return Ok(RpcResult::Err(crate::error::RemoteError::from_json(
            result.get("error"),
        )));
    }
    Err(DshError::Protocol(format!(
        "{endpoint}: result is neither ok nor error"
    )))
}

pub fn http_rpc_status_message(status: u16, endpoint: &str) -> String {
    match status {
        401 => format!("not authenticated for {endpoint} (missing/expired cookie or Host mismatch); log in again"),
        403 => format!("request to {endpoint} refused by the Host/Origin trust fence"),
        404 => format!("endpoint {endpoint} is not served by this Host"),
        415 => format!("Host rejected the content type for {endpoint}"),
        _ => format!("HTTP {status} from {endpoint}"),
    }
}
