//! Physical carrier for one `dsh web` Host: launch-token login, the
//! authority-bound session cookie, plain HTTP exchanges and the WebSocket
//! upgrade, all sent with the right `Host` header and never an `Origin`.
//!
//! Ported from `connection.dart`. The streaming-upload / abort machinery of
//! the Dart original is intentionally not ported yet; the core exchange
//! (login, health, post_json, get, WebSocket upgrade) is.

use crate::error::{DshError, DshResult};
use crate::json::{as_int, as_string};
use reqwest::header::{HeaderValue, COOKIE, HOST, SET_COOKIE};
use serde_json::Value;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use tokio::sync::RwLock;
use url::Url;

/// Signed browser-session cookie minted by `GET /?token=<launch token>`.
///
/// It is bound to the exact `host:port` authority the login used and stays
/// valid for 30 days by default, across `dsh web` restarts that keep the same
/// `DSH_HOME`. The launch token itself changes every process start. Persist
/// the cookie (it is a bearer credential: use secure storage) and re-login
/// only on 401.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DshCookie {
    /// `dsh-auth-<base64url(sha256(authority))>`.
    pub name: String,
    /// `v1.<payload>.<signature>`; opaque to the client.
    pub value: String,
    /// `host:port` the cookie is bound to; requests must send this `Host`.
    pub authority: String,
    pub expires_at_ms: Option<i64>,
}

impl DshCookie {
    pub fn from_json(json: &serde_json::Map<String, Value>) -> Self {
        DshCookie {
            name: as_string(json.get("name")).unwrap_or("").to_string(),
            value: as_string(json.get("value")).unwrap_or("").to_string(),
            authority: as_string(json.get("authority")).unwrap_or("").to_string(),
            expires_at_ms: as_int(json.get("expiresAt")),
        }
    }

    pub fn header(&self) -> String {
        format!("{}={}", self.name, self.value)
    }

    pub fn is_expired_at(&self, now_ms: i64) -> bool {
        matches!(self.expires_at_ms, Some(exp) if now_ms >= exp)
    }

    pub fn to_json(&self) -> serde_json::Map<String, Value> {
        let mut map = serde_json::Map::new();
        map.insert("name".into(), Value::String(self.name.clone()));
        map.insert("value".into(), Value::String(self.value.clone()));
        map.insert("authority".into(), Value::String(self.authority.clone()));
        if let Some(exp) = self.expires_at_ms {
            map.insert("expiresAt".into(), Value::Number(exp.into()));
        }
        map
    }
}

/// The URL `dsh web` prints on stdout once it is ready, e.g.
/// `dsh web: http://127.0.0.1:3080/?token=...`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DshLaunchUrl {
    pub base_uri: Url,
    pub token: String,
}

impl DshLaunchUrl {
    /// Accepts the whole `dsh web: <url>` line or a bare URL; `None` when no
    /// URL with a `token` query parameter is present.
    pub fn try_parse(text: &str) -> Option<Self> {
        let start = text.find("http://").or_else(|| text.find("https://"))?;
        let rest = &text[start..];
        let end = rest.find(|c: char| c.is_whitespace()).unwrap_or(rest.len());
        let uri = Url::parse(&rest[..end]).ok()?;
        let token = uri.query_pairs().find(|(k, _)| k == "token").map(|(_, v)| v.into_owned())?;
        if token.is_empty() {
            return None;
        }
        let mut base = uri.clone();
        base.set_query(None);
        base.set_fragment(None);
        if base.path() == "/" {
            base.set_path("");
        }
        Some(DshLaunchUrl { base_uri: base, token })
    }
}

/// Reachability of the Host as seen by [`DshConnection::check_health`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DshHealth {
    /// `GET /` with the cookie returned 200: the Host is up and the cookie works.
    Ok,
    /// The Host answered 401/403: up, but log in again (or fix `Host`).
    Unauthorized,
    /// Nothing answered (connection refused, DNS, timeout).
    Unreachable,
}

/// Raw HTTP response with the body fully read.
#[derive(Debug, Clone)]
pub struct DshHttpResponse {
    pub status_code: u16,
    /// Raw `Set-Cookie` header values.
    pub set_cookies: Vec<String>,
    /// Lower-cased media type without parameters (`application/json`).
    pub content_type: String,
    /// The media type's parameters (`boundary` of a multipart body).
    pub content_type_parameters: std::collections::HashMap<String, Option<String>>,
    pub body: Vec<u8>,
}

impl DshHttpResponse {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// HTTP + WebSocket carrier to one Host.
///
/// The Host fence requires a loopback or `--trusted-host` `Host` header,
/// refuses any `Origin` that differs from `Host` and any
/// `sec-fetch-site: cross-site`. This class never adds an `Origin`.
/// Use [`host_header`](Self::host_header) when the socket goes through a
/// tunnel whose public name the Host does not trust: the Host only checks
/// the header, so a tunnel that preserves it can present `127.0.0.1:<port>`.
pub struct DshConnection {
    base_uri: Url,
    host_header: Option<String>,
    cookie: RwLock<Option<DshCookie>>,
    client: reqwest::Client,
    client_no_redirect: reqwest::Client,
    connect_timeout: Duration,
    request_timeout: Duration,
    closed: AtomicBool,
}

impl DshConnection {
    pub fn new(
        base_uri: Url,
        host_header: Option<String>,
        cookie: Option<DshCookie>,
        connect_timeout: Duration,
        request_timeout: Duration,
    ) -> DshResult<Self> {
        let normalized = normalize_base(&base_uri)?;
        let client = reqwest::Client::builder()
            .connect_timeout(connect_timeout)
            .timeout(request_timeout)
            .build()
            .map_err(|e| DshError::Transport {
                message: e.to_string(),
                cause: Some(e.to_string()),
            })?;
        let client_no_redirect = reqwest::Client::builder()
            .connect_timeout(connect_timeout)
            .timeout(request_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| DshError::Transport {
                message: e.to_string(),
                cause: Some(e.to_string()),
            })?;
        Ok(DshConnection {
            base_uri: normalized,
            host_header,
            cookie: RwLock::new(cookie),
            client_no_redirect,
            client,
            connect_timeout,
            request_timeout,
            closed: AtomicBool::new(false),
        })
    }

    pub fn base_uri(&self) -> &Url {
        &self.base_uri
    }

    pub fn host_header(&self) -> Option<&str> {
        self.host_header.as_deref()
    }

    /// Authority the Host sees, which is also what the cookie is bound to.
    pub fn authority(&self) -> String {
        match &self.host_header {
            Some(h) => h.clone(),
            None => authority_of(&self.base_uri),
        }
    }

    pub async fn cookie(&self) -> Option<DshCookie> {
        self.cookie.read().await.clone()
    }

    pub fn has_cookie(&self) -> bool {
        self.cookie.try_read().map(|g| g.is_some()).unwrap_or(false)
    }

    pub fn resolve(&self, path: &str) -> Url {
        let normalized = if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{path}")
        };
        let mut url = self.base_uri.clone();
        let joined = format!("{}{}", self.base_uri.path(), normalized);
        url.set_path(&joined);
        url.set_query(None);
        url.set_fragment(None);
        url
    }

    pub fn web_socket_uri(&self, path: &str) -> Url {
        let http = self.resolve(path);
        let mut ws = http.clone();
        match http.scheme() {
            "https" => {
                let _ = ws.set_scheme("wss");
            }
            _ => {
                let _ = ws.set_scheme("ws");
            }
        }
        ws
    }

    /// Exchanges the launch token for the session cookie.
    ///
    /// The token is only accepted on `GET /` (a single `token` parameter);
    /// the Host answers `303 Location: ./` with
    /// `Set-Cookie: dsh-auth-...=v1....; Max-Age=2592000; Path=/; HttpOnly; SameSite=Strict`.
    /// A wrong token, a token from another process, or a token sent on another
    /// path answers 401.
    pub async fn login(&self, token: &str) -> DshResult<DshCookie> {
        let mut uri = self.resolve("/");
        uri.query_pairs_mut().append_pair("token", token);
        let response = self
            .exchange("GET", &uri, None, None, false, self.connect_timeout)
            .await?;
        if response.status_code == 401 {
            return Err(DshError::Http {
                status_code: 401,
                message: "launch token rejected (stale token, other dsh process, or wrong host:port)"
                    .to_string(),
                body: response.text(),
            });
        }
        if response.status_code != 303 && response.status_code != 302 {
            return Err(DshError::Http {
                status_code: response.status_code,
                message: "unexpected login response".to_string(),
                body: response.text(),
            });
        }
        let authority = self.authority();
        let minted = response
            .set_cookies
            .iter()
            .filter_map(|raw| parse_set_cookie(raw, &authority))
            .find(|c| c.name.starts_with("dsh-auth-"));
        let Some(minted) = minted else {
            return Err(DshError::Protocol(
                "login redirect carried no dsh-auth cookie".to_string(),
            ));
        };
        *self.cookie.write().await = Some(minted.clone());
        Ok(minted)
    }

    /// Cheap readiness probe: `GET /` with the cookie.
    pub async fn check_health(&self, timeout: Option<Duration>) -> DshHealth {
        match self
            .exchange(
                "GET",
                &self.resolve("/"),
                None,
                None,
                false,
                timeout.unwrap_or(self.connect_timeout),
            )
            .await
        {
            Ok(response) => match response.status_code {
                200 => DshHealth::Ok,
                401 | 403 => DshHealth::Unauthorized,
                _ => DshHealth::Unreachable,
            },
            Err(DshError::Transport { .. }) => DshHealth::Unreachable,
            Err(_) => DshHealth::Unreachable,
        }
    }

    /// POSTs one JSON body and returns the raw response (any status).
    pub async fn post_json(
        &self,
        path: &str,
        body: &Value,
        timeout: Option<Duration>,
    ) -> DshResult<DshHttpResponse> {
        let bytes = serde_json::to_vec(body).map_err(|e| DshError::Protocol(e.to_string()))?;
        self.exchange(
            "POST",
            &self.resolve(path),
            Some(bytes),
            Some("application/json"),
            true,
            timeout.unwrap_or(self.request_timeout),
        )
        .await
    }

    /// Authenticated GET returning the raw response (any status).
    pub async fn get(&self, path: &str, timeout: Option<Duration>) -> DshResult<DshHttpResponse> {
        self.exchange(
            "GET",
            &self.resolve(path),
            None,
            None,
            true,
            timeout.unwrap_or(self.request_timeout),
        )
        .await
    }

    /// Authenticated GET with query parameters.
    pub async fn get_with_query(
        &self,
        path: &str,
        query: &[(&str, &str)],
        timeout: Option<Duration>,
    ) -> DshResult<DshHttpResponse> {
        let mut uri = self.resolve(path);
        {
            let mut pairs = uri.query_pairs_mut();
            for (key, value) in query {
                pairs.append_pair(key, value);
            }
        }
        self.exchange(
            "GET",
            &uri,
            None,
            None,
            true,
            timeout.unwrap_or(self.request_timeout),
        )
        .await
    }

    /// Opens the authenticated WebSocket (`/api/remote.mux`).
    ///
    /// A missing/expired cookie fails the upgrade with HTTP 401 and a fence
    /// failure with 403; both surface as [`DshError::Http`].
    pub async fn connect_web_socket(
        &self,
        path: &str,
        timeout: Option<Duration>,
    ) -> DshResult<tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >> {
        let uri = self.web_socket_uri(path);
        let host_value = self
            .host_header()
            .map(|s| s.to_string())
            .unwrap_or_else(|| authority_of(&uri));
        let mut request = http::Request::builder()
            .uri(uri.as_str())
            .header("Host", host_value)
            .method("GET");
        if let Some(cookie) = self.cookie().await {
            request = request.header(COOKIE, cookie.header());
        }
        let request = request
            .body(())
            .map_err(|e| DshError::Transport {
                message: e.to_string(),
                cause: Some(e.to_string()),
            })?;
        let deadline = timeout.unwrap_or(self.connect_timeout);
        let connect = tokio_tungstenite::connect_async(request);
        let (stream, _response) = tokio::time::timeout(deadline, connect)
            .await
            .map_err(|_| DshError::Transport {
                message: "WebSocket connect timed out".to_string(),
                cause: None,
            })?
            .map_err(|e| match e {
                tokio_tungstenite::tungstenite::Error::Http(response) => {
                    DshError::Http {
                        status_code: response.status().as_u16(),
                        message: format!("WebSocket upgrade refused: {}", response.status()),
                        body: String::new(),
                    }
                }
                other => DshError::Transport {
                    message: other.to_string(),
                    cause: Some(other.to_string()),
                },
            })?;
        Ok(stream)
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    async fn exchange(
        &self,
        method: &str,
        uri: &Url,
        body: Option<Vec<u8>>,
        content_type: Option<&str>,
        follow_redirects: bool,
        timeout: Duration,
    ) -> DshResult<DshHttpResponse> {
        let method: http::Method = method
            .parse()
            .map_err(|e: http::method::InvalidMethod| DshError::Protocol(e.to_string()))?;
        let client = if follow_redirects {
            &self.client
        } else {
            &self.client_no_redirect
        };
        let mut request = client.request(method, uri.clone());
        if let Some(host) = &self.host_header {
            request = request.header(HOST, host.as_str());
        }
        if let Some(cookie) = self.cookie().await {
            request = request.header(COOKIE, cookie.header());
        }
        if let Some(ct) = content_type {
            request = request.header(reqwest::header::CONTENT_TYPE, ct);
        }
        if let Some(body) = body {
            request = request.body(body);
        }
        request = request.timeout(timeout);
        let response = request.send().await?;
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        let set_cookies: Vec<String> = headers
            .get_all(SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok().map(|s| s.to_string()))
            .collect();
        let (content_type, content_type_parameters) = parse_content_type(headers.get(reqwest::header::CONTENT_TYPE));
        let body_bytes = response.bytes().await?.to_vec();
        Ok(DshHttpResponse {
            status_code: status,
            set_cookies,
            content_type,
            content_type_parameters,
            body: body_bytes,
        })
    }
}

fn parse_content_type(header: Option<&HeaderValue>) -> (String, std::collections::HashMap<String, Option<String>>) {
    let Some(raw) = header.and_then(|v| v.to_str().ok()) else {
        return (String::new(), std::collections::HashMap::new());
    };
    let mut parts = raw.split(';');
    let media = parts.next().unwrap_or("").trim().to_lowercase();
    let mut params = std::collections::HashMap::new();
    for part in parts {
        let part = part.trim();
        if let Some((k, v)) = part.split_once('=') {
            params.insert(
                k.trim().to_lowercase(),
                Some(v.trim().trim_matches('"').to_string()),
            );
        } else if !part.is_empty() {
            params.insert(part.to_lowercase(), None);
        }
    }
    (media, params)
}

fn normalize_base(uri: &Url) -> DshResult<Url> {
    if uri.scheme() != "http" && uri.scheme() != "https" {
        return Err(DshError::Protocol(format!(
            "expected an http(s) URL, got {}",
            uri.scheme()
        )));
    }
    let mut normalized = uri.clone();
    let path = uri.path().trim_end_matches('/');
    normalized.set_path(path);
    normalized.set_query(None);
    normalized.set_fragment(None);
    Ok(normalized)
}

fn authority_of(uri: &Url) -> String {
    let host = uri.host_str().unwrap_or("");
    let default_port = if uri.scheme() == "https" { 443 } else { 80 };
    match uri.port() {
        Some(port) if port != default_port => {
            if host.contains(':') {
                format!("[{host}]:{port}")
            } else {
                format!("{host}:{port}")
            }
        }
        _ => {
            if host.contains(':') {
                format!("[{host}]")
            } else {
                host.to_string()
            }
        }
    }
}

fn parse_set_cookie(raw: &str, authority: &str) -> Option<DshCookie> {
    let mut parts = raw.split(';');
    let first = parts.next()?;
    let eq = first.find('=')?;
    if eq == 0 {
        return None;
    }
    let name = first[..eq].trim().to_string();
    let value = first[eq + 1..].trim().to_string();
    let mut expires_at_ms: Option<i64> = None;
    for attribute in parts {
        let (key, attr_value) = match attribute.split_once('=') {
            Some((k, v)) => (k.trim().to_lowercase(), v.trim()),
            None => (attribute.trim().to_lowercase(), ""),
        };
        if key == "max-age" {
            if let Ok(seconds) = attr_value.parse::<i64>() {
                let now = SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .unwrap_or_default();
                expires_at_ms = Some((now.as_millis() as i64) + seconds * 1000);
            }
        } else if key == "expires" && expires_at_ms.is_none() {
            if let Ok(parsed) = httpdate::parse_http_date(attr_value) {
                expires_at_ms = parsed
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .ok()
                    .map(|d| d.as_millis() as i64);
            }
        }
    }
    Some(DshCookie {
        name,
        value,
        authority: authority.to_string(),
        expires_at_ms,
    })
}

/// Keeps the crate's unused-import surface honest for the tracer shim.
#[allow(dead_code)]
type _Unused = Arc<Mutex<()>>;
