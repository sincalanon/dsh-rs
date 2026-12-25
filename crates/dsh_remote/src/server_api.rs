//! REST client for a ds-harness-remote Server (`/api/v1/*`), ported from
//! `packages/dsh_remote`'s `server/server_api.dart`.

use crate::gateway::RemoteIceServer;
use serde_json::{json, Map, Value};
use std::fmt;
use std::time::Duration;
use url::Url;

pub const DEFAULT_REMOTE_SERVER: &str = "https://dsh.r2049.cn";

pub fn default_remote_server() -> Url {
    Url::parse("https://dsh.r2049.cn").expect("default server URL")
}

/// Normalizes a user-entered Server address to an origin without a trailing
/// slash. HTTPS is required except for loopback / private-network hosts
/// (development and self-hosting on a LAN).
pub fn normalize_server_url(input: &str) -> Result<Url, String> {
    let mut text = input.trim().to_string();
    while text.ends_with('/') {
        text.pop();
    }
    if text.is_empty() {
        return Err("serverUrl is empty".into());
    }
    if !text
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic())
        || !text.contains("://")
    {
        text = format!("https://{text}");
    }
    let uri = Url::parse(&text).map_err(|_| "serverUrl is not a valid URL".to_string())?;
    if !uri.username().is_empty()
        || uri.query().is_some()
        || uri.fragment().is_some()
        || !(uri.path().is_empty() || uri.path() == "/")
    {
        return Err("serverUrl must be a bare origin".into());
    }
    let scheme = uri.scheme().to_ascii_lowercase();
    if scheme != "https" && !(scheme == "http" && is_private_host(uri.host_str().unwrap_or(""))) {
        return Err("serverUrl must use HTTPS (HTTP only for local/private hosts)".into());
    }
    let mut out = Url::parse(&format!(
        "{scheme}://{}{}",
        uri.host_str().unwrap_or(""),
        uri.port().map(|p| format!(":{p}")).unwrap_or_default()
    ))
    .map_err(|_| "serverUrl is not a valid URL".to_string())?;
    out.set_path("");
    Ok(out)
}

pub fn is_private_host(host: &str) -> bool {
    let literal = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = literal.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => {
                v4.is_loopback()
                    || v4.is_private()
                    || v4.is_link_local()
                    || (v4.octets()[0] == 100 && (64..=127).contains(&v4.octets()[1]))
            }
            std::net::IpAddr::V6(v6) => {
                v6.is_loopback() || (v6.octets()[0] & 0xfe) == 0xfc || (v6.octets()[0] == 0xfe && (v6.octets()[1] & 0xc0) == 0x80)
            }
        };
    }
    let lower = host.to_ascii_lowercase();
    lower == "localhost"
        || lower.ends_with(".local")
        || lower.ends_with(".test")
        || lower.ends_with(".localhost")
}

/// `wss://<host>/ws/v1/connect` for `server`.
pub fn control_socket_url(server: &Url) -> Url {
    let mut uri = server.clone();
    let _ = uri.set_scheme(if server.scheme() == "https" {
        "wss"
    } else {
        "ws"
    });
    uri.set_path("/ws/v1/connect");
    uri.set_query(None);
    uri.set_fragment(None);
    uri
}

/// A Server REST failure, from the `{error: {code, message, retryable}}`
/// envelope or the HTTP status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteApiException {
    pub code: String,
    pub message: String,
    pub status: Option<u16>,
    pub retryable: bool,
}

impl RemoteApiException {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        RemoteApiException {
            code: code.into(),
            message: message.into(),
            status: None,
            retryable: false,
        }
    }

    pub fn is_auth_failure(&self) -> bool {
        matches!(
            self.code.as_str(),
            "AUTH_INVALID" | "TOKEN_EXPIRED" | "AUTH_REQUIRED" | "ACCOUNT_AUTH_REQUIRED"
        )
    }
}

impl fmt::Display for RemoteApiException {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.status {
            Some(status) => write!(
                f,
                "RemoteApiException({}{}, HTTP {status}): {}",
                self.code,
                if self.retryable { ", retryable" } else { "" },
                self.message
            ),
            None => write!(f, "RemoteApiException({}): {}", self.code, self.message),
        }
    }
}

impl std::error::Error for RemoteApiException {}

/// Server-owned OAuth provider (ids are opaque).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthProvider {
    pub id: String,
    pub display_name: String,
    pub start_url: String,
    /// `None` when the provider cannot be used for the QR/poll sign-in.
    pub qr_start_url: Option<String>,
}

impl OAuthProvider {
    pub fn supports_qr_login(&self) -> bool {
        self.qr_start_url.is_some()
    }
}

/// A started QR sign-in session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QrLoginSession {
    pub qr_id: String,
    /// Same-origin page to open in a browser / Custom Tab (or show as QR).
    pub scan_url: Url,
    pub expires_in: Duration,
    pub provider: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QrPollResult {
    Pending,
    Expired,
    Complete { account_token: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountLogin {
    pub token: String,
    pub account: String,
    pub expires_at_ms: Option<i64>,
}

/// Device descriptor sent at registration. Client descriptors never carry
/// `harnessVersion`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceDescriptor {
    pub device_id: String,
    pub name: String,
    pub role: String,
    pub platform: String,
    pub identity_key: String,
    pub client_version: String,
}

impl DeviceDescriptor {
    pub fn to_json(&self) -> Map<String, Value> {
        let mut map = Map::new();
        map.insert("deviceId".into(), Value::String(self.device_id.clone()));
        map.insert("name".into(), Value::String(self.name.clone()));
        map.insert("role".into(), Value::String(self.role.clone()));
        map.insert("platform".into(), Value::String(self.platform.clone()));
        map.insert("identityKey".into(), Value::String(self.identity_key.clone()));
        map.insert("clientVersion".into(), Value::String(self.client_version.clone()));
        map
    }

    /// Throws unless the descriptor is valid for registration.
    pub fn validate(&self) -> Result<(), String> {
        let uuid = regex_is_uuid(&self.device_id) || regex_is_ulid(&self.device_id);
        if !uuid {
            return Err("deviceId must be a UUID or ULID".into());
        }
        if self.name.trim().is_empty() || self.name.len() > 128 {
            return Err("name is invalid".into());
        }
        Ok(())
    }
}

fn regex_is_uuid(value: &str) -> bool {
    let parts: Vec<&str> = value.split('-').collect();
    parts.len() == 5
        && parts[0].len() == 8
        && parts[1].len() == 4
        && parts[2].len() == 4
        && parts[3].len() == 4
        && parts[4].len() == 12
        && value
            .chars()
            .all(|c| c.is_ascii_hexdigit() || c == '-')
}

fn regex_is_ulid(value: &str) -> bool {
    value.len() == 26
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() && !matches!(c, 'I' | 'L' | 'O' | 'U' | 'i' | 'l' | 'o' | 'u'))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceTokenPair {
    pub access_token: String,
    pub access_token_expires_at_ms: i64,
    pub refresh_token: String,
    pub refresh_token_expires_at_ms: i64,
}

impl DeviceTokenPair {
    pub fn parse(map: &Map<String, Value>) -> Result<Self, RemoteApiException> {
        let access_token = map
            .get("accessToken")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                RemoteApiException::new(
                    "INVALID_MESSAGE",
                    "The server returned invalid device tokens.",
                )
            })?;
        let access_expires = map
            .get("accessTokenExpiresAt")
            .and_then(Value::as_i64)
            .ok_or_else(|| {
                RemoteApiException::new(
                    "INVALID_MESSAGE",
                    "The server returned invalid device tokens.",
                )
            })?;
        let refresh_token = map
            .get("refreshToken")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                RemoteApiException::new(
                    "INVALID_MESSAGE",
                    "The server returned invalid device tokens.",
                )
            })?;
        let refresh_expires = map
            .get("refreshTokenExpiresAt")
            .and_then(Value::as_i64)
            .ok_or_else(|| {
                RemoteApiException::new(
                    "INVALID_MESSAGE",
                    "The server returned invalid device tokens.",
                )
            })?;
        Ok(DeviceTokenPair {
            access_token: access_token.to_string(),
            access_token_expires_at_ms: access_expires,
            refresh_token: refresh_token.to_string(),
            refresh_token_expires_at_ms: refresh_expires,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerHostListing {
    pub device_id: String,
    pub name: String,
    pub platform: String,
    pub membership_id: String,
    pub online: bool,
    pub client_version: Option<String>,
    pub harness_version: Option<String>,
    pub last_seen_at_ms: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedPeer {
    pub device_id: String,
    pub name: String,
    pub role: String,
    pub platform: String,
    pub identity_key: String,
    pub membership_id: String,
    pub online: bool,
    pub last_seen_at_ms: Option<i64>,
    pub client_version: Option<String>,
    pub harness_version: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RemoteServerCapabilities {
    pub device_pairing: Option<String>,
    pub device_pairing_qr: Option<String>,
}

pub struct RemoteServerApi {
    pub server_url: Url,
    pub timeout: Duration,
    client: reqwest::Client,
}

impl RemoteServerApi {
    pub fn new(server_url: &str, timeout: Duration) -> Result<Self, RemoteApiException> {
        let server_url = normalize_server_url(server_url).map_err(|e| {
            RemoteApiException::new("INVALID_MESSAGE", e)
        })?;
        let client = reqwest::Client::builder()
            .connect_timeout(timeout)
            .timeout(timeout)
            .build()
            .map_err(|e| RemoteApiException::new("CONNECTION_FAILED", e.to_string()))?;
        Ok(RemoteServerApi {
            server_url,
            timeout,
            client,
        })
    }

    pub async fn health(&self) -> Result<(), RemoteApiException> {
        let body = self.request("GET", "/health", None, None, None, None).await?;
        if body.get("status").and_then(Value::as_str) != Some("ok") {
            return Err(RemoteApiException::new(
                "CONNECTION_FAILED",
                "The server health check failed.",
            ));
        }
        Ok(())
    }

    /// Server-defined OAuth providers; falls back to the legacy per-provider
    /// status endpoints only when the discovery endpoint is 404.
    pub async fn oauth_providers(&self) -> Result<Vec<OAuthProvider>, RemoteApiException> {
        match self
            .request("GET", "/api/v1/auth/oauth/providers", None, None, None, None)
            .await
        {
            Ok(body) => parse_oauth_providers(&Value::Object(body)),
            Err(error) if error.status == Some(404) => {
                let mut legacy = Vec::new();
                for (id, name, status, start) in [
                    (
                        "zhihu",
                        "知乎",
                        "/api/v1/auth/oauth/status",
                        "/api/v1/auth/oauth/start",
                    ),
                    (
                        "github",
                        "GitHub",
                        "/api/v1/auth/oauth/github/status",
                        "/api/v1/auth/oauth/github/start",
                    ),
                ] {
                    match self.request("GET", status, None, None, None, None).await {
                        Ok(body) if body.get("configured") == Some(&Value::Bool(true)) => {
                            legacy.push(OAuthProvider {
                                id: id.into(),
                                display_name: name.into(),
                                start_url: start.into(),
                                qr_start_url: Some(format!("/api/v1/auth/oauth/qr/start?provider={id}")),
                            });
                        }
                        Ok(_) => {}
                        Err(e) if e.status == Some(404) => {}
                        Err(e) => return Err(e),
                    }
                }
                Ok(legacy)
            }
            Err(e) => Err(e),
        }
    }

    /// `POST <qrStartUrl>` → `{qrId, scanUrl, expiresIn, provider?}`.
    pub async fn start_qr_login(&self, provider: &OAuthProvider) -> Result<QrLoginSession, RemoteApiException> {
        let Some(path) = &provider.qr_start_url else {
            return Err(RemoteApiException::new(
                "INVALID_MESSAGE",
                "This provider does not support QR sign-in.",
            ));
        };
        let body = self
            .request("POST", path, Some(json!({})), None, None, None)
            .await?;
        let qr_id = body.get("qrId").and_then(Value::as_str);
        let expires_in = body.get("expiresIn").and_then(Value::as_i64);
        let scan_url = body
            .get("scanUrl")
            .and_then(Value::as_str)
            .and_then(|s| self.same_origin_scan_url(s));
        if !matches!(qr_id, Some(id) if id.len() >= 20)
            || !matches!(expires_in, Some(n) if n > 0)
            || scan_url.is_none()
            || body
                .get("provider")
                .is_some_and(|p| p.as_str() != Some(provider.id.as_str()))
        {
            return Err(RemoteApiException::new(
                "INVALID_MESSAGE",
                "The server returned an invalid QR sign-in session.",
            ));
        }
        Ok(QrLoginSession {
            qr_id: qr_id.unwrap().to_string(),
            scan_url: scan_url.unwrap(),
            expires_in: Duration::from_secs(expires_in.unwrap() as u64),
            provider: Some(provider.id.clone()),
        })
    }

    /// `GET /api/v1/auth/oauth/qr/{qrId}`: the token is returned exactly once.
    pub async fn poll_qr_login(&self, qr_id: &str) -> Result<QrPollResult, RemoteApiException> {
        let body = self
            .request(
                "GET",
                &format!("/api/v1/auth/oauth/qr/{}", percent_encode(qr_id)),
                None,
                None,
                None,
                None,
            )
            .await?;
        match body.get("status").and_then(Value::as_str) {
            Some("pending") => Ok(QrPollResult::Pending),
            Some("expired") => Ok(QrPollResult::Expired),
            Some("complete") => {
                let token = body.get("token").and_then(Value::as_str);
                match token {
                    Some(token) if token.len() >= 16 => Ok(QrPollResult::Complete {
                        account_token: token.to_string(),
                    }),
                    _ => Err(RemoteApiException::new(
                        "INVALID_MESSAGE",
                        "The server returned an invalid QR sign-in status.",
                    )),
                }
            }
            _ => Err(RemoteApiException::new(
                "INVALID_MESSAGE",
                "The server returned an invalid QR sign-in status.",
            )),
        }
    }

    /// Email/password sign-in (self-hosted Server; also the hosted one).
    pub async fn login_with_password(
        &self,
        email: &str,
        password: &str,
    ) -> Result<AccountLogin, RemoteApiException> {
        let body = self
            .request(
                "POST",
                "/api/v1/auth/login",
                Some(json!({"email": email.trim(), "password": password})),
                None,
                None,
                None,
            )
            .await?;
        let token = body.get("token").and_then(Value::as_str);
        let account = body.get("account").and_then(Value::as_str);
        if !matches!(token, Some(t) if t.len() >= 16)
            || !matches!(account, Some(a) if !a.is_empty())
        {
            return Err(RemoteApiException::new(
                "INVALID_MESSAGE",
                "The server returned an invalid account login.",
            ));
        }
        Ok(AccountLogin {
            token: token.unwrap().to_string(),
            account: account.unwrap().to_string(),
            expires_at_ms: body.get("expiresAt").and_then(Value::as_i64),
        })
    }

    /// `GET /api/v1/auth/me` with an account (web) token → account name.
    pub async fn account_me(&self, account_token: &str) -> Result<String, RemoteApiException> {
        let body = self
            .request("GET", "/api/v1/auth/me", None, Some(account_token), None, None)
            .await?;
        body.get("account")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .ok_or_else(|| {
                RemoteApiException::new(
                    "INVALID_MESSAGE",
                    "The server returned an invalid account profile.",
                )
            })
    }

    /// `POST /api/v1/devices/register` under an account token.
    pub async fn register_device(
        &self,
        device: &DeviceDescriptor,
        account_token: &str,
    ) -> Result<DeviceTokenPair, RemoteApiException> {
        device.validate().map_err(|e| RemoteApiException::new("INVALID_MESSAGE", e))?;
        let body = self
            .request(
                "POST",
                "/api/v1/devices/register",
                Some(json!({"v": 1, "device": Value::Object(device.to_json())})),
                Some(account_token),
                None,
                None,
            )
            .await?;
        DeviceTokenPair::parse(&body)
    }

    /// `POST /api/v1/auth/refresh` (rotates the refresh token).
    pub async fn refresh(
        &self,
        device_id: &str,
        refresh_token: &str,
    ) -> Result<DeviceTokenPair, RemoteApiException> {
        let body = self
            .request(
                "POST",
                "/api/v1/auth/refresh",
                Some(json!({"deviceId": device_id, "refreshToken": refresh_token})),
                None,
                None,
                None,
            )
            .await?;
        DeviceTokenPair::parse(&body)
    }

    /// Hosts this client may reach (same-account membership).
    pub async fn list_hosts(&self, access_token: &str) -> Result<Vec<ServerHostListing>, RemoteApiException> {
        let body = self
            .request("GET", "/api/v1/devices", None, Some(access_token), None, None)
            .await?;
        let Some(items) = body.get("items").and_then(Value::as_array) else {
            return Err(RemoteApiException::new(
                "INVALID_MESSAGE",
                "The server returned an invalid device list.",
            ));
        };
        let mut hosts = Vec::new();
        for raw in items {
            let Some(item) = raw.as_object() else {
                continue;
            };
            if item.get("role").and_then(Value::as_str) != Some("host")
                || item.get("deviceId").and_then(Value::as_str).is_none()
                || item.get("name").and_then(Value::as_str).is_none()
                || item.get("platform").and_then(Value::as_str).is_none()
                || item
                    .get("membershipId")
                    .and_then(Value::as_str)
                    .is_none_or(str::is_empty)
            {
                continue;
            }
            let last_seen = item.get("lastSeenAt").and_then(Value::as_i64);
            hosts.push(ServerHostListing {
                device_id: item["deviceId"].as_str().unwrap().to_string(),
                name: item["name"].as_str().unwrap().to_string(),
                platform: item["platform"].as_str().unwrap().to_string(),
                membership_id: item["membershipId"].as_str().unwrap().to_string(),
                online: item.get("online") == Some(&Value::Bool(true)),
                client_version: item.get("clientVersion").and_then(Value::as_str).map(str::to_string),
                harness_version: item.get("harnessVersion").and_then(Value::as_str).map(str::to_string),
                last_seen_at_ms: last_seen.filter(|n| *n > 0),
            });
        }
        Ok(hosts)
    }

    /// `GET /api/v1/devices/{id}`: descriptor with the identity key.
    pub async fn device(&self, access_token: &str, device_id: &str) -> Result<AuthorizedPeer, RemoteApiException> {
        let item = self
            .request(
                "GET",
                &format!("/api/v1/devices/{}", percent_encode(device_id)),
                None,
                Some(access_token),
                None,
                None,
            )
            .await?;
        let role = item.get("role").and_then(Value::as_str);
        if !matches!(role, Some("host") | Some("client"))
            || item
                .get("deviceId")
                .and_then(Value::as_str)
                .is_none_or(str::is_empty)
            || item.get("name").and_then(Value::as_str).is_none_or(str::is_empty)
            || item.get("platform").and_then(Value::as_str).is_none()
            || item
                .get("identityKey")
                .and_then(Value::as_str)
                .is_none_or(str::is_empty)
            || item
                .get("membershipId")
                .and_then(Value::as_str)
                .is_none_or(str::is_empty)
        {
            return Err(RemoteApiException::new(
                "INVALID_MESSAGE",
                "The server returned an invalid peer descriptor.",
            ));
        }
        // Older deployments inline presence; newer Servers expose it separately.
        // Absence is not an offline verdict.
        let presence = if item.get("online").is_some_and(Value::is_boolean) {
            item.clone()
        } else {
            let value = self
                .request(
                    "GET",
                    &format!("/api/v1/devices/{}/presence", percent_encode(device_id)),
                    None,
                    Some(access_token),
                    None,
                    None,
                )
                .await?;
            if !value.get("online").is_some_and(Value::is_boolean)
                || value
                    .get("deviceId")
                    .and_then(Value::as_str)
                    .is_some_and(|id| id != device_id)
            {
                return Err(RemoteApiException::new(
                    "INVALID_MESSAGE",
                    "The server returned invalid device presence.",
                ));
            }
            value
        };
        let last_seen = presence.get("lastSeenAt").and_then(Value::as_i64);
        Ok(AuthorizedPeer {
            device_id: item["deviceId"].as_str().unwrap().to_string(),
            name: item["name"].as_str().unwrap().to_string(),
            role: role.unwrap().to_string(),
            platform: item["platform"].as_str().unwrap().to_string(),
            identity_key: item["identityKey"].as_str().unwrap().to_string(),
            membership_id: item["membershipId"].as_str().unwrap().to_string(),
            online: presence["online"].as_bool().unwrap_or(false),
            last_seen_at_ms: last_seen.filter(|n| *n > 0),
            client_version: item.get("clientVersion").and_then(Value::as_str).map(str::to_string),
            harness_version: item.get("harnessVersion").and_then(Value::as_str).map(str::to_string),
        })
    }

    /// `DELETE /api/v1/devices/self`: revokes this device on the Server.
    pub async fn revoke_self(&self, access_token: &str) -> Result<(), RemoteApiException> {
        self.request("DELETE", "/api/v1/devices/self", None, Some(access_token), None, None)
            .await?;
        Ok(())
    }

    /// `DELETE /api/v1/device-memberships/{peerDeviceId}`.
    pub async fn revoke_membership(
        &self,
        access_token: &str,
        peer_device_id: &str,
    ) -> Result<(), RemoteApiException> {
        self.request(
            "DELETE",
            &format!("/api/v1/device-memberships/{}", percent_encode(peer_device_id)),
            None,
            Some(access_token),
            None,
            None,
        )
        .await?;
        Ok(())
    }

    /// Discovers one authorized Host's gateway using this client device's token.
    pub async fn discover_host_gateway(
        &self,
        access_token: &str,
        host_id: &str,
    ) -> Result<Url, RemoteApiException> {
        let path = format!("/api/v1/routing/hosts/{}", percent_encode(host_id));
        let mut headers = Map::new();
        headers.insert("Cache-Control".into(), Value::String("no-store".into()));
        match self
            .request("GET", &path, None, Some(access_token), Some(headers), None)
            .await
        {
            Ok(body) => parse_host_gateway(&self.server_url, &body),
            Err(error) if error.status == Some(404) => Ok(self.server_url.clone()),
            Err(error) => Err(error),
        }
    }

    /// `GET /api/v1/turn/credentials?connection_id=`: STUN / TURN servers.
    pub async fn turn_credentials(
        &self,
        access_token: &str,
        connection_id: &str,
        gateway: Option<&Url>,
    ) -> Result<Vec<RemoteIceServer>, RemoteApiException> {
        let body = self
            .request(
                "GET",
                &format!(
                    "/api/v1/turn/credentials?connection_id={}",
                    percent_encode(connection_id)
                ),
                None,
                Some(access_token),
                None,
                gateway,
            )
            .await?;
        let Some(servers) = body.get("iceServers").and_then(Value::as_array) else {
            return Ok(Vec::new());
        };
        let mut result = Vec::new();
        for raw in servers {
            let Some(server) = raw.as_object() else {
                continue;
            };
            let urls: Option<Vec<String>> = match server.get("urls") {
                Some(Value::String(url)) => Some(vec![url.clone()]),
                Some(Value::Array(list)) if !list.is_empty() && list.iter().all(|u| u.is_string()) => {
                    Some(list.iter().filter_map(|u| u.as_str().map(str::to_string)).collect())
                }
                _ => None,
            };
            if let Some(urls) = urls {
                result.push(RemoteIceServer {
                    urls,
                    username: server.get("username").and_then(Value::as_str).map(str::to_string),
                    credential: server.get("credential").and_then(Value::as_str).map(str::to_string),
                });
            }
        }
        Ok(result)
    }

    /// Login discovery's `capabilities` (`devicePairing`, `devicePairingQr`).
    /// A Server without the discovery endpoint (404) declares none; any other
    /// failure is reported, never read as "unsupported".
    pub async fn server_capabilities(&self) -> Result<RemoteServerCapabilities, RemoteApiException> {
        match self
            .request("GET", "/api/v1/auth/oauth/providers", None, None, None, None)
            .await
        {
            Ok(body) => {
                let capabilities = body.get("capabilities").and_then(Value::as_object);
                if !body.get("items").is_some_and(Value::is_array)
                    || (body.contains_key("capabilities") && capabilities.is_none())
                {
                    return Err(RemoteApiException::new(
                        "INVALID_MESSAGE",
                        "The server returned invalid sign-in capabilities.",
                    ));
                }
                Ok(RemoteServerCapabilities {
                    device_pairing: capabilities
                        .and_then(|c| c.get("devicePairing"))
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    device_pairing_qr: capabilities
                        .and_then(|c| c.get("devicePairingQr"))
                        .and_then(Value::as_str)
                        .map(str::to_string),
                })
            }
            Err(error) if error.status == Some(404) => Ok(RemoteServerCapabilities::default()),
            Err(error) => Err(error),
        }
    }

    /// `POST /api/v1/device-pairing/resolve`: the session behind a short code.
    pub async fn resolve_pairing(&self, ticket: &str) -> Result<Map<String, Value>, RemoteApiException> {
        self.request(
            "POST",
            "/api/v1/device-pairing/resolve",
            Some(json!({"ticket": ticket})),
            None,
            None,
            None,
        )
        .await
    }

    /// One proof-carrying pairing POST; `raw_json` is sent byte for byte.
    pub async fn pairing_post(
        &self,
        path: &str,
        raw_json: &str,
        proof: &str,
    ) -> Result<Map<String, Value>, RemoteApiException> {
        let valid = {
            let parts: Vec<&str> = path.split('/').collect();
            parts.len() >= 5
                && parts[0].is_empty()
                && parts[1] == "api"
                && parts[2] == "v1"
                && parts[3] == "device-pairing"
                && parts[4] == "sessions"
                && parts.get(5).is_some_and(|s| is_uuid(s))
                && parts.get(6).is_some_and(|s| !s.is_empty())
        };
        if !valid {
            return Err(RemoteApiException::new(
                "INVALID_MESSAGE",
                "Invalid pairing path.",
            ));
        }
        let mut headers = Map::new();
        headers.insert(
            "X-DSH-Pairing-Proof".into(),
            Value::String(proof.into()),
        );
        self.request_raw("POST", path, raw_json, None, Some(headers), None)
            .await
    }

    async fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<Value>,
        bearer: Option<&str>,
        headers: Option<Map<String, Value>>,
        gateway: Option<&Url>,
    ) -> Result<Map<String, Value>, RemoteApiException> {
        self.request_inner(method, path, body, None, bearer, headers, gateway).await
    }

    async fn request_raw(
        &self,
        method: &str,
        path: &str,
        raw_json: &str,
        bearer: Option<&str>,
        headers: Option<Map<String, Value>>,
        gateway: Option<&Url>,
    ) -> Result<Map<String, Value>, RemoteApiException> {
        self.request_inner(method, path, None, Some(raw_json.to_string()), bearer, headers, gateway)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn request_inner(
        &self,
        method: &str,
        path: &str,
        body: Option<Value>,
        raw_json: Option<String>,
        bearer: Option<&str>,
        headers: Option<Map<String, Value>>,
        gateway: Option<&Url>,
    ) -> Result<Map<String, Value>, RemoteApiException> {
        let base = gateway.unwrap_or(&self.server_url);
        let mut uri = base.clone();
        uri.set_path(&format!("{}{}", base.path().trim_end_matches('/'), path));
        if uri.origin() != base.origin() {
            return Err(RemoteApiException::new(
                "INVALID_MESSAGE",
                "Refusing a cross-origin Server request.",
            ));
        }
        let mut request = self.client.request(method.parse().map_err(|e: http::method::InvalidMethod| {
            RemoteApiException::new("INVALID_MESSAGE", e.to_string())
        })?, uri);
        request = request.header(reqwest::header::ACCEPT, "application/json");
        if let Some(bearer) = bearer {
            request = request.header(
                reqwest::header::AUTHORIZATION,
                format!("Bearer {bearer}"),
            );
        }
        if let Some(headers) = headers {
            for (key, value) in headers {
                if let Value::String(v) = value {
                    request = request.header(key, v);
                }
            }
        }
        if let Some(raw_json) = &raw_json {
            request = request
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(raw_json.clone());
        } else if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.map_err(|e| RemoteApiException {
            code: "CONNECTION_FAILED".into(),
            message: format!("Server request failed: {e}"),
            status: None,
            retryable: true,
        })?;
        let status = response.status().as_u16();
        let text = response.text().await.map_err(|e| RemoteApiException {
            code: "CONNECTION_FAILED".into(),
            message: format!("Server request failed: {e}"),
            status: None,
            retryable: true,
        })?;
        let decoded: Option<Value> = if text.is_empty() {
            None
        } else {
            match serde_json::from_str(&text) {
                Ok(v) => Some(v),
                Err(_) => {
                    if status < 300 {
                        return Err(RemoteApiException {
                            code: "INVALID_MESSAGE".into(),
                            message: "The server returned invalid JSON.".into(),
                            status: Some(status),
                            retryable: false,
                        });
                    }
                    None
                }
            }
        };
        if (200..300).contains(&status) {
            return Ok(decoded.and_then(|v| v.as_object().cloned()).unwrap_or_default());
        }
        let error = decoded
            .as_ref()
            .and_then(|d| d.get("error"))
            .and_then(Value::as_object);
        let server_code = error
            .and_then(|e| e.get("code"))
            .and_then(Value::as_str)
            .map(str::to_string)
            .or_else(|| decoded.as_ref().and_then(|d| d.get("code")).and_then(Value::as_str).map(str::to_string));
        let code = match status {
            429 => "RATE_LIMITED".to_string(),
            405 => "METHOD_NOT_FOUND".to_string(),
            404
                if (path.starts_with("/api/v1/routing/hosts/")
                    || path.starts_with("/api/v1/device-memberships/"))
                    && server_code.as_deref().is_none_or(str::is_empty) =>
            {
                "NOT_FOUND".to_string()
            }
            _ => server_code.unwrap_or_else(|| status_code(status)),
        };
        let message = error
            .and_then(|e| e.get("message"))
            .and_then(Value::as_str)
            .map(str::to_string)
            .or_else(|| decoded.as_ref().and_then(|d| d.get("detail")).and_then(Value::as_str).map(str::to_string))
            .unwrap_or_else(|| "The server rejected the request.".to_string());
        Err(RemoteApiException {
            code,
            message,
            status: Some(status),
            retryable: error
                .and_then(|e| e.get("retryable"))
                .and_then(Value::as_bool)
                .unwrap_or(status >= 500 || status == 429),
        })
    }

    fn same_origin_scan_url(&self, value: &str) -> Option<Url> {
        if value.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return None;
        }
        let uri = Url::parse(value).ok()?;
        if uri.origin() == self.server_url.origin() {
            Some(uri)
        } else {
            None
        }
    }
}

fn parse_oauth_providers(body: &Value) -> Result<Vec<OAuthProvider>, RemoteApiException> {
    let Some(items) = body.get("items").and_then(Value::as_array) else {
        return Err(RemoteApiException::new(
            "INVALID_MESSAGE",
            "The server returned invalid OAuth providers.",
        ));
    };
    let mut ids = std::collections::HashSet::new();
    let mut providers = Vec::new();
    for raw in items {
        let Some(item) = raw.as_object() else {
            return Err(RemoteApiException::new(
                "INVALID_MESSAGE",
                "The server returned invalid OAuth providers.",
            ));
        };
        let id = item.get("id").and_then(Value::as_str);
        let name = item.get("displayName").and_then(Value::as_str);
        let start = item.get("startUrl").and_then(Value::as_str);
        let qr = item.get("qrStartUrl").and_then(Value::as_str);
        if !matches!(id, Some(id) if !id.is_empty() && id.len() <= 128 && id.chars().next().is_some_and(|c| c.is_ascii_alphanumeric()))
            || !ids.insert(id.unwrap().to_string())
            || !matches!(name, Some(name) if !name.trim().is_empty() && name.len() <= 128)
            || !matches!(start, Some(s) if is_auth_entry_path(s))
            || !qr.is_none_or(is_auth_entry_path)
        {
            return Err(RemoteApiException::new(
                "INVALID_MESSAGE",
                "The server returned invalid OAuth providers.",
            ));
        }
        providers.push(OAuthProvider {
            id: id.unwrap().to_string(),
            display_name: name.unwrap().to_string(),
            start_url: start.unwrap().to_string(),
            qr_start_url: qr.map(str::to_string),
        });
    }
    Ok(providers)
}

fn is_auth_entry_path(value: &str) -> bool {
    if !value.starts_with("/api/v1/auth/") {
        return false;
    }
    if value
        .bytes()
        .any(|b| b < 0x20 || b == 0x7f || b == b'\\' || b == b'#' || b.is_ascii_whitespace())
    {
        return false;
    }
    !value
        .split('?')
        .next()
        .unwrap_or("")
        .split('/')
        .any(|s| s == "." || s == ".." || s.contains('%'))
}

fn status_code(status: u16) -> String {
    match status {
        401 => "AUTH_INVALID".into(),
        403 => "AUTH_REQUIRED".into(),
        404 => "DEVICE_NOT_FOUND".into(),
        409 => "DEVICE_OWNERSHIP_REQUIRED".into(),
        _ if status >= 500 => "CONNECTION_FAILED".into(),
        _ => "INVALID_MESSAGE".into(),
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

fn percent_encode(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn parse_host_gateway(server_url: &Url, body: &Map<String, Value>) -> Result<Url, RemoteApiException> {
    // The gateway origin is returned as `gateway` (string) or `origin`.
    let raw = body
        .get("gateway")
        .or_else(|| body.get("origin"))
        .and_then(Value::as_str)
        .ok_or_else(|| {
            RemoteApiException::new(
                "INVALID_MESSAGE",
                "The server returned an invalid gateway discovery.",
            )
        })?;
    let parsed = Url::parse(raw).map_err(|_| {
        RemoteApiException::new("INVALID_MESSAGE", "The server returned an invalid gateway origin.")
    })?;
    if parsed.scheme() != "https" && !(parsed.scheme() == "http" && is_private_host(parsed.host_str().unwrap_or(""))) {
        return Err(RemoteApiException::new(
            "INVALID_MESSAGE",
            "The server returned an invalid gateway origin.",
        ));
    }
    let _ = server_url;
    Ok(parsed)
}
