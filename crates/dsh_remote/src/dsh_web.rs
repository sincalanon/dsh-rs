//! Hosted Web grants over one authenticated Noise session, ported from
//! `packages/dsh_remote`'s `dsh_web.dart`.
//!
//! Never reconnects or replays a request. Queues are shared per Noise
//! session, so close must finish before the next open.

use crate::rpc_client::RemoteRpcException;
use crate::tunnel_carrier::RemoteHostSession;
use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use url::Url;

/// A payload-free validation failure: never attach a grant or RPC response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteDshWebException {
    pub code: String,
}

impl RemoteDshWebException {
    pub fn new(code: impl Into<String>) -> Self {
        RemoteDshWebException { code: code.into() }
    }
}

impl std::fmt::Display for RemoteDshWebException {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RemoteDshWebException({})", self.code)
    }
}

impl std::error::Error for RemoteDshWebException {}

/// Legacy opt-in restriction for callers that only allow official tunnel parents.
pub const DEFAULT_DSH_WEB_TUNNEL_DOMAINS: [&str; 2] = ["tun.4ba.io", "hostc.4ba.io"];

/// How far this phone's clock may run ahead of the Server's: a grant still
/// counts as fresh this long past `expiresAt` (the Worker enforces the real
/// deadline; a wrong phone clock must not block every open).
pub const DSH_WEB_CLOCK_SKEW: Duration = Duration::from_secs(60);

/// Only for roots returned by `dsh.web.open` on the authenticated Noise session.
/// An explicit parent list can further restrict the Host-assigned tunnel origin.
pub fn is_trusted_dsh_web_root(uri: &Url, trusted_tunnel_domains: Option<&HashSet<String>>) -> bool {
    if uri.scheme() != "https"
        || uri.host_str().is_none_or(str::is_empty)
        || !matches!(uri.port_or_known_default(), Some(p) if (1..=65535).contains(&p))
        || !uri.username().is_empty()
        || !(uri.path().is_empty() || uri.path() == "/")
        || uri.query().is_some()
        || uri.fragment().is_some()
    {
        return false;
    }
    let host = uri.host_str().unwrap_or("");
    if !host.contains(':') {
        // IPv4 or hostname: each label must be a valid host label.
        if !host.split('.').all(is_host_label) {
            return false;
        }
    }
    match trusted_tunnel_domains {
        None => true,
        Some(domains) => {
            let Some(dot) = host.find('.') else {
                return false;
            };
            dot > 0 && domains.contains(&host[dot + 1..])
        }
    }
}

fn is_host_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 63
        && bytes[0].is_ascii_alphanumeric()
        && bytes[bytes.len() - 1].is_ascii_alphanumeric()
        && bytes.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-')
}

/// Operation-local, single-use grant, redeemed by a form the WebView submits
/// from the tunnel's own origin.
pub struct RemoteDshWebGrant {
    url: Url,
    expires_at_ms: i64,
    grant: Mutex<Option<String>>,
    now: Arc<dyn Fn() -> i64 + Send + Sync>,
}

impl RemoteDshWebGrant {
    /// The base URL to load [`take_exchange_page`](Self::take_exchange_page)
    /// at: same origin as the tunnel, never fetched itself.
    pub fn exchange_base(&self) -> Url {
        self.url.join("/__remote/session-bootstrap").unwrap()
    }

    pub fn exchange_url(&self) -> Url {
        self.url.join("/__remote/session").unwrap()
    }

    /// A page that POSTs the grant to `exchangeUrl` as soon as it loads, from
    /// the tunnel's own origin. A native POST (Android `postUrl`, iOS
    /// URLRequest) can carry an opaque `Origin: null`, which the Worker
    /// refuses; a form on the tunnel's own origin sends that origin, and the
    /// same WebView then takes the session cookie and follows the 303 to `/`.
    /// Consumes the grant.
    pub fn take_exchange_page(&self) -> Result<String, RemoteDshWebException> {
        let grant = self.grant.lock().unwrap().take();
        let Some(grant) = grant else {
            return Err(RemoteDshWebException::new("GRANT_CONSUMED"));
        };
        if self.expires_at_ms + DSH_WEB_CLOCK_SKEW.as_millis() as i64 <= (self.now)() {
            return Err(RemoteDshWebException::new("GRANT_EXPIRED"));
        }
        // The grant is 43 base64url characters (checked in open): safe as an
        // attribute value as is.
        Ok(format!(
            concat!(
                "<!doctype html><meta name=\"referrer\" content=\"same-origin\">",
                "<meta http-equiv=\"Content-Security-Policy\" ",
                "content=\"default-src 'none'; script-src 'unsafe-inline'; form-action 'self'\">",
                "<form method=\"post\" action=\"/__remote/session\">",
                "<input type=\"hidden\" name=\"browserGrant\" value=\"{grant}\"></form>",
                "<script>document.forms[0].submit()</script>"
            ),
            grant = grant
        ))
    }

    pub fn discard(&self) {
        *self.grant.lock().unwrap() = None;
    }
}

impl std::fmt::Debug for RemoteDshWebGrant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RemoteDshWebGrant(redacted)")
    }
}

pub struct RemoteDshWeb {
    session: Arc<RemoteHostSession>,
    trusted_tunnel_domains: Option<HashSet<String>>,
    now: Arc<dyn Fn() -> i64 + Send + Sync>,
    queue: Arc<tokio::sync::Mutex<()>>,
}

impl RemoteDshWeb {
    pub fn new(
        session: Arc<RemoteHostSession>,
        trusted_tunnel_domains: Option<HashSet<String>>,
    ) -> Self {
        RemoteDshWeb {
            session,
            trusted_tunnel_domains,
            now: Arc::new(|| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_millis() as i64)
                    .unwrap_or(0)
            }),
            queue: Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    pub fn supported(&self) -> bool {
        !self.session.is_closed()
            && self
                .session
                .capabilities
                .iter()
                .any(|c| c == "dsh.web.v1")
    }

    pub async fn open(&self) -> Result<Arc<RemoteDshWebGrant>, RemoteDshWebException> {
        let _guard = self.queue.lock().await;
        if !self.supported() {
            return Err(RemoteDshWebException::new(if self.session.is_closed() {
                "CONNECTION_NOT_FOUND"
            } else {
                "FEATURE_NOT_SUPPORTED"
            }));
        }
        let result = self
            .session
            .rpc
            .call(
                "dsh.web.open",
                serde_json::Value::Object(Default::default()),
                Some(Duration::from_secs(25)),
            )
            .await
            .map_err(|e: RemoteRpcException| RemoteDshWebException::new(e.code))?;
        let Some(map) = result.as_object() else {
            return Err(RemoteDshWebException::new("INVALID_WEB_RESPONSE"));
        };
        let raw_url = map.get("url").and_then(serde_json::Value::as_str);
        let grant = map.get("browserGrant").and_then(serde_json::Value::as_str);
        let expires_at = map.get("expiresAt").and_then(serde_json::Value::as_i64);
        let url = raw_url
            .filter(|u| is_root_url(u))
            .and_then(|u| Url::parse(u).ok());
        let Some(url) = url.filter(|u| is_trusted_dsh_web_root(u, self.trusted_tunnel_domains.as_ref()))
        else {
            return Err(RemoteDshWebException::new("UNTRUSTED_WEB_URL"));
        };
        if !matches!(grant, Some(g) if g.len() == 43 && g.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
            || expires_at.is_none()
        {
            return Err(RemoteDshWebException::new("INVALID_WEB_RESPONSE"));
        }
        if expires_at.unwrap() + DSH_WEB_CLOCK_SKEW.as_millis() as i64 <= (self.now)() {
            return Err(RemoteDshWebException::new("GRANT_EXPIRED"));
        }
        Ok(Arc::new(RemoteDshWebGrant {
            url: url.join("/").unwrap(),
            expires_at_ms: expires_at.unwrap(),
            grant: Mutex::new(Some(grant.unwrap().to_string())),
            now: self.now.clone(),
        }))
    }

    pub async fn close(&self) -> Result<bool, RemoteDshWebException> {
        let _guard = self.queue.lock().await;
        if self.session.is_closed() {
            return Ok(false);
        }
        let result = self
            .session
            .rpc
            .call(
                "dsh.web.close",
                serde_json::Value::Object(Default::default()),
                Some(Duration::from_secs(10)),
            )
            .await
            .map_err(|e: RemoteRpcException| RemoteDshWebException::new(e.code))?;
        if result.as_object().and_then(|m| m.get("closed")) != Some(&serde_json::Value::Bool(true)) {
            return Err(RemoteDshWebException::new("INVALID_WEB_RESPONSE"));
        }
        Ok(true)
    }
}

fn is_root_url(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("https://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
            (host, Some(port))
        }
        _ => (authority, None),
    };
    if host.is_empty() || host.contains('@') {
        return false;
    }
    if let Some(port) = port {
        if !(1..=65535).contains(&port.parse::<u16>().unwrap_or(0)) {
            return false;
        }
    }
    let path = rest[authority.len()..].trim_end_matches(['?', '#']);
    path.is_empty() || path == "/"
}
