//! Account sign-in, device identity, Host directory/pinning and connect.
//! Ported from `packages/dsh_remote`'s `account/remote_account.dart`.
//!
//! Everything secret (identity private key, access/refresh tokens, Host
//! pins) goes through a [`SecretStore`], partitioned by Server origin. The
//! account web token from sign-in is used once to register this device and
//! never stored.
//!
//! Not yet ported: QR/browser sign-in polling (`RemoteLogin`), device
//! pairing (`claimPairing`), WebRTC direct transports, and the gateway
//! route cache. `connect_host` uses the Relay transport only.

use crate::crypto::{constant_time_equals, format_fingerprint, identity_fingerprint, X25519KeyPair};
use crate::pairing::PairingException;
use crate::protocol::uuid_v7;
use crate::relay_transport::RelayTransport;
use crate::rpc_client::{RemoteRpcClient, RemoteRpcException};
use crate::secure_channel::SecureChannel;
use crate::secret_store::SecretStore;
use crate::server_api::{
    normalize_server_url, AuthorizedPeer, DeviceDescriptor, DeviceTokenPair, OAuthProvider,
    QrPollResult, RemoteApiException, RemoteServerApi, DEFAULT_REMOTE_SERVER,
};
use crate::tunnel_carrier::{
    RemoteConnectException, RemoteFailure, RemoteHostSession, RemoteTunnelCarrier,
};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use url::Url;

pub use crate::tunnel_carrier::{RemoteConnectException as ConnectException, RemoteFailure as Failure};

/// The signed-in account on one Server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteUser {
    /// Account name (email or OAuth account id) as the Server reports it.
    pub account: String,
    /// This app's client device id on the Server.
    pub device_id: String,
    pub server_url: Url,
    /// The provider this device signed in with (github, zhihu, google, password).
    pub provider: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteHostTrust {
    /// Pinned identity key matches the Server descriptor.
    Pinned,
    /// Never connected: the key will be pinned on first connect.
    Unpinned,
    /// The Server now reports a different key than the pinned one: connecting
    /// fails closed until the user re-trusts it (`forget_host`).
    KeyChanged,
    /// The descriptor could not be fetched.
    Unknown,
}

/// A Host this account may connect to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteHost {
    /// Host device id.
    pub id: String,
    /// Untrusted display name (escape / truncate in UI).
    pub name: String,
    /// `linux`, `darwin`, `win32`, ...
    pub platform: String,
    pub online: bool,
    /// DSH (Harness) version running on the Host, when reported.
    pub harness_version: Option<String>,
    /// ds-harness-remote plugin version on the Host.
    pub plugin_version: Option<String>,
    pub last_seen_at_ms: Option<i64>,
    /// Noise static key from the Server descriptor.
    pub identity_key: Option<String>,
    /// Key pinned on this device, if any.
    pub pinned_identity_key: Option<String>,
    pub trust: RemoteHostTrust,
    pub membership_id: Option<String>,
}

impl RemoteHost {
    /// `ABCD EF01 2345` of `identity_key` (compare with the Host's display).
    pub fn fingerprint(&self) -> Option<String> {
        self.identity_key
            .as_ref()
            .and_then(|key| identity_fingerprint(key).ok())
            .map(|f| format_fingerprint(&f))
    }
}

/// Decides whether to trust a Host seen for the first time (show
/// [`RemoteHost::fingerprint`] and ask the user). Return `false` to refuse.
pub type HostTrustPrompt = Arc<
    dyn Fn(RemoteHost) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = bool> + Send>,
        > + Send
        + Sync,
>;

#[derive(Debug, Clone)]
struct Identity {
    device_id: String,
    private_key: String,
    public_key: String,
    name: String,
    platform: String,
}

impl Identity {
    fn to_json(&self) -> Map<String, Value> {
        let mut map = Map::new();
        map.insert("v".into(), Value::Number(1.into()));
        map.insert("deviceId".into(), Value::String(self.device_id.clone()));
        map.insert("privateKey".into(), Value::String(self.private_key.clone()));
        map.insert("publicKey".into(), Value::String(self.public_key.clone()));
        map.insert("name".into(), Value::String(self.name.clone()));
        map.insert("platform".into(), Value::String(self.platform.clone()));
        map
    }

    fn from_json(json: &Value) -> Result<Self, ()> {
        let map = json.as_object().ok_or(())?;
        let get = |k: &str| map.get(k).and_then(Value::as_str).ok_or(());
        Ok(Identity {
            device_id: get("deviceId")?.to_string(),
            private_key: get("privateKey")?.to_string(),
            public_key: get("publicKey")?.to_string(),
            name: get("name")?.to_string(),
            platform: get("platform")?.to_string(),
        })
    }
}

#[derive(Debug, Clone)]
struct Credentials {
    device_id: String,
    account: String,
    access_token: String,
    access_token_expires_at_ms: i64,
    refresh_token: String,
    refresh_token_expires_at_ms: i64,
    provider: Option<String>,
}

impl Credentials {
    fn from_tokens(device_id: &str, account: &str, tokens: &DeviceTokenPair, provider: Option<String>) -> Self {
        Credentials {
            device_id: device_id.to_string(),
            account: account.to_string(),
            access_token: tokens.access_token.clone(),
            access_token_expires_at_ms: tokens.access_token_expires_at_ms,
            refresh_token: tokens.refresh_token.clone(),
            refresh_token_expires_at_ms: tokens.refresh_token_expires_at_ms,
            provider,
        }
    }

    fn to_json(&self) -> Map<String, Value> {
        let mut map = Map::new();
        map.insert("v".into(), Value::Number(1.into()));
        map.insert("deviceId".into(), Value::String(self.device_id.clone()));
        map.insert("account".into(), Value::String(self.account.clone()));
        map.insert("accessToken".into(), Value::String(self.access_token.clone()));
        map.insert(
            "accessTokenExpiresAt".into(),
            Value::Number(self.access_token_expires_at_ms.into()),
        );
        map.insert("refreshToken".into(), Value::String(self.refresh_token.clone()));
        map.insert(
            "refreshTokenExpiresAt".into(),
            Value::Number(self.refresh_token_expires_at_ms.into()),
        );
        if let Some(provider) = &self.provider {
            map.insert("provider".into(), Value::String(provider.clone()));
        }
        map
    }

    fn from_json(json: &Value) -> Result<Self, ()> {
        let map = json.as_object().ok_or(())?;
        let get = |k: &str| map.get(k).and_then(Value::as_str).ok_or(());
        let get_num = |k: &str| map.get(k).and_then(Value::as_i64).ok_or(());
        Ok(Credentials {
            device_id: get("deviceId")?.to_string(),
            account: get("account")?.to_string(),
            access_token: get("accessToken")?.to_string(),
            access_token_expires_at_ms: get_num("accessTokenExpiresAt")?,
            refresh_token: get("refreshToken")?.to_string(),
            refresh_token_expires_at_ms: get_num("refreshTokenExpiresAt")?,
            provider: map.get("provider").and_then(Value::as_str).map(str::to_string),
        })
    }
}

#[derive(Debug, Clone)]
struct Pin {
    identity_key: String,
    name: String,
    pinned_at_ms: i64,
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// One account on one ds-harness-remote Server.
pub struct RemoteAccount {
    pub server_url: Url,
    pub device_name: String,
    pub platform: String,
    pub client_version: String,
    pub login_poll_interval: Duration,
    pub pairing_poll_interval: Duration,
    pub api: Arc<RemoteServerApi>,
    secrets: Arc<dyn SecretStore>,
    scope: String,
    inner: Mutex<AccountInner>,
    self_weak: std::sync::OnceLock<std::sync::Weak<Self>>,
}

struct AccountInner {
    identity: Option<Identity>,
    credentials: Option<Credentials>,
    restored: bool,
    restoring: Option<tokio::sync::oneshot::Receiver<()>>,
    pins: Option<HashMap<String, Pin>>,
    closed: bool,
}

impl RemoteAccount {
    pub fn new(
        secrets: Arc<dyn SecretStore>,
        server_url: Option<&str>,
        device_name: String,
        platform: String,
        client_version: String,
    ) -> Result<Arc<Self>, RemoteApiException> {
        let server_url = normalize_server_url(server_url.unwrap_or(DEFAULT_REMOTE_SERVER))
            .map_err(|e| RemoteApiException::new("INVALID_MESSAGE", e))?;
        let api = Arc::new(RemoteServerApi::new(server_url.as_str(), Duration::from_secs(10))?);
        let scope = {
            let digest = Sha256::digest(server_url.origin().ascii_serialization().as_bytes());
            digest.iter().map(|b| format!("{b:02x}")).collect::<String>()[..24].to_string()
        };
        let account = RemoteAccount {
            server_url,
            device_name,
            platform,
            client_version,
            login_poll_interval: Duration::from_secs(2),
            pairing_poll_interval: Duration::from_millis(2500),
            api,
            secrets,
            scope,
            inner: Mutex::new(AccountInner {
                identity: None,
                credentials: None,
                restored: false,
                restoring: None,
                pins: None,
                closed: false,
            }),
            self_weak: std::sync::OnceLock::new(),
        };
        let arc = Arc::new(account);
        let _ = arc.self_weak.set(Arc::downgrade(&arc));
        Ok(arc)
    }

    fn identity_key(&self) -> String {
        format!("dsh_remote.v1.{}.identity", self.scope)
    }

    fn credentials_key(&self) -> String {
        format!("dsh_remote.v1.{}.credentials", self.scope)
    }

    fn pins_key(&self) -> String {
        format!("dsh_remote.v1.{}.pins", self.scope)
    }

    /// The signed-in user, restoring stored credentials on first call; `None`
    /// when signed out or the refresh token expired.
    pub async fn current_user(&self) -> Option<RemoteUser> {
        self.restore().await;
        let inner = self.inner.lock().unwrap();
        let credentials = inner.credentials.clone()?;
        if credentials.refresh_token_expires_at_ms <= now_ms() + 30_000 {
            return None;
        }
        Some(RemoteUser {
            account: credentials.account,
            device_id: credentials.device_id,
            server_url: self.server_url.clone(),
            provider: credentials.provider,
        })
    }

    async fn restore(&self) {
        if self.inner.lock().unwrap().restored {
            return;
        }
        let (tx, rx) = tokio::sync::oneshot::channel();
        let wait_rx = {
            let mut inner = self.inner.lock().unwrap();
            if inner.restored {
                return;
            }
            if inner.restoring.is_some() {
                Some(rx)
            } else {
                inner.restoring = Some(rx);
                None
            }
        };
        if let Some(rx) = wait_rx {
            let _ = rx.await;
            return;
        }
        self.read_stored_account().await;
        {
            let mut inner = self.inner.lock().unwrap();
            inner.restored = true;
            inner.restoring = None;
        }
        let _ = tx.send(());
    }

    async fn read_stored_account(&self) {
        let identity = self.secrets.read(&self.identity_key()).await;
        if let Some(text) = identity {
            if let Ok(json) = serde_json::from_str::<Value>(&text) {
                if let Ok(parsed) = Identity::from_json(&json) {
                    self.inner.lock().unwrap().identity = Some(parsed);
                }
            }
        }
        let credentials = self.secrets.read(&self.credentials_key()).await;
        if let Some(text) = credentials {
            if let Ok(json) = serde_json::from_str::<Value>(&text) {
                if let Ok(parsed) = Credentials::from_json(&json) {
                    let device_matches = self
                        .inner
                        .lock()
                        .unwrap()
                        .identity
                        .as_ref()
                        .is_none_or(|id| id.device_id == parsed.device_id);
                    if device_matches {
                        self.inner.lock().unwrap().credentials = Some(parsed);
                    }
                }
            }
        }
    }

    /// QR-capable sign-in providers of this Server (empty on a self-hosted
    /// Server: use `login_with_password`).
    pub async fn login_providers(&self) -> Result<Vec<OAuthProvider>, RemoteConnectException> {
        let providers = self
            .api
            .oauth_providers()
            .await
            .map_err(|e| RemoteConnectException {
                failure: Box::new(RemoteFailure::new(e.code, e.message, e.retryable)),
            })?;
        Ok(providers
            .into_iter()
            .filter(|p| p.supports_qr_login())
            .collect())
    }

    /// Email/password sign-in (self-hosted Server; also the hosted one).
    pub async fn login_with_password(
        &self,
        email: &str,
        password: &str,
    ) -> Result<RemoteUser, RemoteConnectException> {
        let login = self
            .api
            .login_with_password(email, password)
            .await
            .map_err(|e| RemoteConnectException {
                failure: Box::new(RemoteFailure::new(e.code, e.message, e.retryable)),
            })?;
        self.register_with_account_token(&login.token, &login.account, Some("password"))
            .await
    }

    async fn register_with_account_token(
        &self,
        account_token: &str,
        account: &str,
        provider: Option<&str>,
    ) -> Result<RemoteUser, RemoteConnectException> {
        let identity = self.ensure_identity(false).await?;
        let descriptor = DeviceDescriptor {
            device_id: identity.device_id.clone(),
            name: identity.name.clone(),
            role: "client".into(),
            platform: identity.platform.clone(),
            identity_key: identity.public_key.clone(),
            client_version: self.client_version.clone(),
        };
        let tokens = self
            .api
            .register_device(&descriptor, account_token)
            .await
            .map_err(|e| RemoteConnectException {
                failure: Box::new(RemoteFailure::new(e.code, e.message, e.retryable)),
            })?;
        let credentials = Credentials::from_tokens(
            &identity.device_id,
            account,
            &tokens,
            provider.map(str::to_string),
        );
        self.save_credentials(credentials).await;
        Ok(RemoteUser {
            account: account.to_string(),
            device_id: identity.device_id,
            server_url: self.server_url.clone(),
            provider: provider.map(str::to_string),
        })
    }

    async fn ensure_identity(&self, rotate: bool) -> Result<Identity, RemoteConnectException> {
        {
            let inner = self.inner.lock().unwrap();
            if let Some(existing) = &inner.identity {
                if !rotate {
                    return Ok(existing.clone());
                }
            }
        }
        let keys = X25519KeyPair::generate();
        let identity = Identity {
            device_id: uuid_v7(),
            private_key: keys.private_key_base64url(),
            public_key: keys.public_key_base64url(),
            name: self.device_name.clone(),
            platform: self.platform.clone(),
        };
        let text = serde_json::to_string(&identity.to_json()).unwrap();
        self.secrets.write(&self.identity_key(), &text).await;
        self.inner.lock().unwrap().identity = Some(identity.clone());
        self.drop_credentials(None).await;
        Ok(identity)
    }

    async fn save_credentials(&self, credentials: Credentials) {
        let text = serde_json::to_string(&credentials.to_json()).unwrap();
        self.secrets.write(&self.credentials_key(), &text).await;
        self.inner.lock().unwrap().credentials = Some(credentials);
    }

    async fn drop_credentials(&self, owner: Option<&Credentials>) {
        let should_drop = {
            let inner = self.inner.lock().unwrap();
            match (&inner.credentials, owner) {
                (Some(current), Some(owner)) => current.device_id == owner.device_id
                    && current.refresh_token == owner.refresh_token,
                (Some(_), None) => true,
                _ => false,
            }
        };
        if should_drop {
            self.inner.lock().unwrap().credentials = None;
            self.secrets.delete(&self.credentials_key()).await;
        }
    }

    /// Signs out: revokes this device on the Server (best effort) and
    /// deletes its tokens. A revoked device identity is discarded too; Host
    /// pins are kept.
    pub async fn logout(&self, revoke_device: bool) -> Result<(), RemoteConnectException> {
        self.restore().await;
        let credentials = self.inner.lock().unwrap().credentials.clone();
        if revoke_device {
            if let Some(credentials) = &credentials {
                if let Ok(token) = self.access_token(false).await {
                    let _ = self.api.revoke_self(&token).await;
                    let _ = credentials;
                }
            }
            self.inner.lock().unwrap().identity = None;
            self.secrets.delete(&self.identity_key()).await;
        }
        self.drop_credentials(None).await;
        Ok(())
    }

    /// Forces a token rotation (normally automatic, 60 s before expiry).
    pub async fn refresh(&self) -> Result<(), RemoteConnectException> {
        self.access_token(true).await?;
        Ok(())
    }

    /// A valid device access token, refreshing it when it expires within a
    /// minute. Throws `ACCOUNT_AUTH_REQUIRED` when signed out.
    pub async fn access_token(&self, force_refresh: bool) -> Result<String, RemoteConnectException> {
        self.restore().await;
        let credentials = self.inner.lock().unwrap().credentials.clone();
        let Some(credentials) = credentials else {
            return Err(RemoteConnectException {
                failure: Box::new(RemoteFailure::new(
                    "ACCOUNT_AUTH_REQUIRED",
                    "Sign in to the remote Server first.",
                    false,
                )),
            });
        };
        if !force_refresh && credentials.access_token_expires_at_ms > now_ms() + 60_000 {
            return Ok(credentials.access_token);
        }
        self.rotate(&credentials).await
    }

    async fn rotate(&self, credentials: &Credentials) -> Result<String, RemoteConnectException> {
        if credentials.refresh_token_expires_at_ms <= now_ms() {
            self.drop_credentials(Some(credentials)).await;
            return Err(RemoteConnectException {
                failure: Box::new(RemoteFailure::new(
                    "ACCOUNT_AUTH_REQUIRED",
                    "The device sign-in expired; sign in again.",
                    false,
                )),
            });
        }
        match self
            .api
            .refresh(&credentials.device_id, &credentials.refresh_token)
            .await
        {
            Ok(tokens) => {
                let next = Credentials::from_tokens(
                    &credentials.device_id,
                    &credentials.account,
                    &tokens,
                    credentials.provider.clone(),
                );
                self.save_credentials(next).await;
                Ok(tokens.access_token)
            }
            Err(error) => {
                if error.retryable || error.code == "CONNECTION_FAILED" || error.code == "RATE_LIMITED" {
                    Err(RemoteConnectException {
                        failure: Box::new(RemoteFailure::new(error.code, error.message, true)),
                    })
                } else {
                    self.drop_credentials(Some(credentials)).await;
                    Err(RemoteConnectException {
                        failure: Box::new(RemoteFailure::new(
                            "ACCOUNT_AUTH_REQUIRED",
                            format!(
                                "The Server refused the device token ({}); sign in again.",
                                error.code
                            ),
                            false,
                        )),
                    })
                }
            }
        }
    }

    /// Hosts this account may reach, with trust state from local pins.
    pub async fn list_hosts(&self) -> Result<Vec<RemoteHost>, RemoteConnectException> {
        let token = self.access_token(false).await?;
        let listings = self
            .api
            .list_hosts(&token)
            .await
            .map_err(|e| RemoteConnectException {
                failure: Box::new(RemoteFailure::new(e.code, e.message, e.retryable)),
            })?;
        let pins = self.load_pins().await;
        let mut hosts = Vec::new();
        for listing in listings {
            let mut identity_key = None;
            let mut trust = RemoteHostTrust::Unknown;
            if let Ok(peer) = self.api.device(&token, &listing.device_id).await {
                identity_key = Some(peer.identity_key.clone());
                trust = match pins.get(&listing.device_id) {
                    Some(pin) if constant_time_equals(pin.identity_key.as_bytes(), peer.identity_key.as_bytes()) => {
                        RemoteHostTrust::Pinned
                    }
                    Some(_) => RemoteHostTrust::KeyChanged,
                    None => RemoteHostTrust::Unpinned,
                };
            }
            hosts.push(RemoteHost {
                id: listing.device_id.clone(),
                name: listing.name,
                platform: listing.platform,
                online: listing.online,
                harness_version: listing.harness_version,
                plugin_version: listing.client_version,
                last_seen_at_ms: listing.last_seen_at_ms,
                identity_key,
                pinned_identity_key: pins.get(&listing.device_id).map(|p| p.identity_key.clone()),
                trust,
                membership_id: Some(listing.membership_id),
            });
        }
        Ok(hosts)
    }

    /// Forgets the pinned key for `host_id` (re-trust on next connect).
    pub async fn forget_host(&self, host_id: &str) {
        let mut pins = self.load_pins().await;
        pins.remove(host_id);
        self.save_pins(pins).await;
    }

    /// Removes this device's membership with `host_id` on the Server.
    pub async fn remove_host(&self, host_id: &str) -> Result<(), RemoteConnectException> {
        let token = self.access_token(false).await?;
        self.api
            .revoke_membership(&token, host_id)
            .await
            .map_err(|e| RemoteConnectException {
                failure: Box::new(RemoteFailure::new(e.code, e.message, e.retryable)),
            })?;
        self.forget_host(host_id).await;
        Ok(())
    }

    async fn load_pins(&self) -> HashMap<String, Pin> {
        if let Some(pins) = &self.inner.lock().unwrap().pins {
            return pins.clone();
        }
        let mut pins = HashMap::new();
        if let Some(text) = self.secrets.read(&self.pins_key()).await {
            if let Ok(json) = serde_json::from_str::<Value>(&text) {
                if let Some(map) = json.as_object() {
                    for (id, raw) in map {
                        if let Some(entry) = raw.as_object() {
                            if let (Some(key), Some(name), Some(at)) = (
                                entry.get("identityKey").and_then(Value::as_str),
                                entry.get("name").and_then(Value::as_str),
                                entry.get("pinnedAt").and_then(Value::as_i64),
                            ) {
                                pins.insert(
                                    id.clone(),
                                    Pin {
                                        identity_key: key.to_string(),
                                        name: name.to_string(),
                                        pinned_at_ms: at,
                                    },
                                );
                            }
                        }
                    }
                }
            }
        }
        self.inner.lock().unwrap().pins = Some(pins.clone());
        pins
    }

    async fn save_pins(&self, pins: HashMap<String, Pin>) {
        let mut map = Map::new();
        for (id, pin) in &pins {
            let mut entry = Map::new();
            entry.insert("identityKey".into(), Value::String(pin.identity_key.clone()));
            entry.insert("name".into(), Value::String(pin.name.clone()));
            entry.insert("pinnedAt".into(), Value::Number(pin.pinned_at_ms.into()));
            map.insert(id.clone(), Value::Object(entry));
        }
        self.secrets
            .write(&self.pins_key(), &serde_json::to_string(&Value::Object(map)).unwrap())
            .await;
        self.inner.lock().unwrap().pins = Some(pins);
    }

    async fn check_pin(
        &self,
        host: &RemoteHost,
        peer: &AuthorizedPeer,
        confirm: Option<&HostTrustPrompt>,
    ) -> Result<String, RemoteConnectException> {
        let pins = self.load_pins().await;
        if let Some(pin) = pins.get(&host.id) {
            if !constant_time_equals(pin.identity_key.as_bytes(), peer.identity_key.as_bytes()) {
                return Err(RemoteConnectException {
                    failure: Box::new(RemoteFailure::new(
                        "PEER_IDENTITY_MISMATCH",
                        format!(
                            "The identity key of Host \"{}\" changed (pinned {}, Server reports {}). Refusing to connect.",
                            host.name,
                            identity_fingerprint(&pin.identity_key).unwrap_or_default(),
                            identity_fingerprint(&peer.identity_key).unwrap_or_default(),
                        ),
                        false,
                    )),
                });
            }
            return Ok(pin.identity_key.clone());
        }
        if let Some(confirm) = confirm {
            let candidate = RemoteHost {
                id: host.id.clone(),
                name: peer.name.clone(),
                platform: peer.platform.clone(),
                online: peer.online,
                harness_version: peer.harness_version.clone(),
                plugin_version: peer.client_version.clone(),
                last_seen_at_ms: peer.last_seen_at_ms,
                identity_key: Some(peer.identity_key.clone()),
                pinned_identity_key: None,
                trust: RemoteHostTrust::Unpinned,
                membership_id: Some(peer.membership_id.clone()),
            };
            if !confirm(candidate).await {
                return Err(RemoteConnectException {
                    failure: Box::new(RemoteFailure::new(
                        "HOST_NOT_TRUSTED",
                        "The new Host identity was not confirmed.",
                        false,
                    )),
                });
            }
        }
        let mut pins = pins;
        pins.insert(
            host.id.clone(),
            Pin {
                identity_key: peer.identity_key.clone(),
                name: peer.name.clone(),
                pinned_at_ms: now_ms(),
            },
        );
        self.save_pins(pins).await;
        Ok(peer.identity_key.clone())
    }

    /// Connects to a Host through the Relay, returning a [`RemoteTunnelCarrier`]
    /// usable with [`dsh_core::DshClient::with_carrier`].
    ///
    /// Steps: authorized descriptor + pin check (fails closed before any
    /// socket), Control WebSocket `hello`/`connect`, Noise IK against the
    /// pinned key, then `harness.transport.describe` capability probe.
    pub async fn connect_host(
        &self,
        host: &RemoteHost,
        confirm_new_host: Option<HostTrustPrompt>,
        timeout: Duration,
    ) -> Result<Arc<RemoteTunnelCarrier>, RemoteConnectException> {
        self.restore().await;
        let identity = self
            .inner
            .lock()
            .unwrap()
            .identity
            .clone()
            .ok_or_else(|| RemoteConnectException {
                failure: Box::new(RemoteFailure::new(
                    "ACCOUNT_AUTH_REQUIRED",
                    "Sign in to the remote Server first.",
                    false,
                )),
            })?;
        let mut token = self.access_token(false).await?;
        // 1. Authorized descriptor + pin check (fails closed before any socket).
        let peer = match self.api.device(&token, &host.id).await {
            Ok(peer) => peer,
            Err(error) if error.status == Some(403) || !error.is_auth_failure() => {
                return Err(RemoteConnectException {
                    failure: Box::new(RemoteFailure::new(error.code, error.message, error.retryable)),
                });
            }
            Err(_) => {
                token = self.access_token(true).await?;
                self.api.device(&token, &host.id).await.map_err(|e| {
                    RemoteConnectException {
                        failure: Box::new(RemoteFailure::new(e.code, e.message, e.retryable)),
                    }
                })?
            }
        };
        if peer.role != "host" || peer.device_id != host.id {
            return Err(RemoteConnectException {
                failure: Box::new(RemoteFailure::new(
                    "INVALID_MESSAGE",
                    "The Server returned an invalid Host descriptor.",
                    false,
                )),
            });
        }
        if !peer.online {
            return Err(RemoteConnectException {
                failure: Box::new(RemoteFailure::new("HOST_OFFLINE", "The Host is offline.", true)),
            });
        }
        let host_key = self.check_pin(host, &peer, confirm_new_host.as_ref()).await?;

        // 2. Data plane: Control WebSocket + Relay.
        let gateway = self
            .api
            .discover_host_gateway(&token, &host.id)
            .await
            .map_err(|e| RemoteConnectException {
                failure: Box::new(RemoteFailure::new(e.code, e.message, e.retryable)),
            })?;
        let control_url = crate::server_api::control_socket_url(&gateway);
        let transport = RelayTransport::connect(
            control_url,
            identity.device_id.clone(),
            token,
            host.id.clone(),
            Some(self.client_version.clone()),
            timeout,
            false,
            None,
        )
        .await
        .map_err(|e| RemoteConnectException {
            failure: Box::new(RemoteFailure::new(e.code, e.message, e.retryable)),
        })?;

        // 3. Noise IK (client = initiator) against the pinned key.
        let channel = SecureChannel::establish(
            transport.clone(),
            &identity.device_id,
            &identity.private_key,
            &identity.public_key,
            &host.id,
            &host_key,
            Duration::from_secs(10),
        )
        .await
        .map_err(|e| RemoteConnectException {
            failure: Box::new(RemoteFailure::new(e.code, e.message, e.retryable)),
        })?;
        let rpc = RemoteRpcClient::new(channel, Duration::from_secs(35));

        // 4. Capability probe: the first RPC must be harness.transport.describe.
        let description = rpc
            .call(
                "harness.transport.describe",
                Value::Object(Default::default()),
                Some(Duration::from_secs(10)),
            )
            .await
            .map_err(|e: RemoteRpcException| RemoteConnectException {
                failure: Box::new(RemoteFailure::new(e.code, e.message, e.retryable)),
            })?;
        let Some(description) = description.as_object() else {
            return Err(RemoteConnectException {
                failure: Box::new(RemoteFailure::new(
                    "INVALID_MESSAGE",
                    "The Host returned invalid transport capabilities.",
                    false,
                )),
            });
        };
        let Some(raw) = description.get("capabilities").and_then(Value::as_array) else {
            return Err(RemoteConnectException {
                failure: Box::new(RemoteFailure::new(
                    "INVALID_MESSAGE",
                    "The Host returned invalid transport capabilities.",
                    false,
                )),
            });
        };
        if raw.len() > 128
            || raw
                .iter()
                .any(|c| !matches!(c, Value::String(s) if !s.is_empty()))
            || raw.iter().collect::<std::collections::HashSet<_>>().len() != raw.len()
        {
            return Err(RemoteConnectException {
                failure: Box::new(RemoteFailure::new(
                    "INVALID_MESSAGE",
                    "The Host returned invalid transport capabilities.",
                    false,
                )),
            });
        }
        let capabilities: Vec<String> = raw
            .iter()
            .filter_map(|c| c.as_str().map(str::to_string))
            .collect();
        let v3 = capabilities.iter().any(|c| c == "harness.remote.v3");
        let v1 = capabilities.iter().any(|c| c == "harness.remote.v1");
        let agents_only_cap = capabilities.iter().any(|c| c == "agent.backends.v1" || c == "dsh.go.agents.v1");
        if v3 && v1 {
            return Err(RemoteConnectException {
                failure: Box::new(RemoteFailure::new(
                    "INVALID_MESSAGE",
                    "The Host advertised conflicting Harness Session formats.",
                    false,
                )),
            });
        }
        if !v3 && !agents_only_cap {
            return Err(RemoteConnectException {
                failure: Box::new(RemoteFailure::new(
                    "HARNESS_VERSION_INCOMPATIBLE",
                    if v1 {
                        "The Host runs a pre-0.1.5 DSH (Session format v1); this client needs DSH 0.2.x (Session V3)."
                    } else {
                        "The Host exposes no Typert Remote carrier (harness.remote.v3); update its ds-harness-remote plugin."
                    },
                    false,
                )),
            });
        }
        rpc.negotiate_secure_messages(&capabilities)
            .await
            .map_err(|e| RemoteConnectException {
                failure: Box::new(RemoteFailure::new(e.code, e.message, e.retryable)),
            })?;
        let has_dsh = v3
            && !capabilities.iter().any(|c| c == "dshgo.agents-only.v1")
            && description.get("hasDsh") != Some(&Value::Bool(false));
        let session = Arc::new(RemoteHostSession::new(
            rpc,
            capabilities,
            peer.harness_version.clone().or_else(|| {
                description
                    .get("harnessVersion")
                    .and_then(Value::as_str)
                    .map(str::to_string)
            }),
            has_dsh,
            description
                .get("gatewayId")
                .and_then(Value::as_str)
                .map(str::to_string),
            "relay".into(),
        ));

        let host_id = host.id.clone();
        let carrier = RemoteTunnelCarrier::new(
            host_id,
            Arc::new(move |_previous| {
                let session = session.clone();
                Box::pin(async move { Ok(session) })
            }),
            Duration::from_secs(65),
            Duration::from_secs(15),
            Duration::from_secs(25),
            Duration::from_secs(10),
        );
        Ok(carrier)
    }

    fn upgrade_account(&self) -> std::sync::Weak<RemoteAccount> {
        self.self_weak
            .get()
            .cloned()
            .expect("RemoteAccount self_weak not set")
    }

    /// Closes the account's HTTP client.
    pub async fn close(&self) {
        self.inner.lock().unwrap().closed = true;
    }
}

// ---------------------------------------------------------------------------
// QR / browser sign-in

/// An in-progress QR / browser sign-in. Open `login_url` in a Custom Tab or
/// the browser (or render it as a QR code for another phone); `result`
/// completes once the account authorized this device, polling the Server
/// every `login_poll_interval` until `expires_at`.
pub struct RemoteLogin {
    pub login_url: Url,
    pub provider_id: String,
    pub expires_at_ms: i64,
    result: tokio::sync::oneshot::Receiver<Result<RemoteUser, RemoteConnectException>>,
    cancel: Arc<AtomicBool>,
}

impl RemoteLogin {
    /// Completes with the signed-in user, or fails with
    /// [`RemoteConnectException`] (`LOGIN_EXPIRED`, `LOGIN_CANCELLED`, ...).
    pub async fn result(self) -> Result<RemoteUser, RemoteConnectException> {
        self.result.await.unwrap_or(Err(RemoteConnectException {
            failure: Box::new(RemoteFailure::new("LOGIN_CANCELLED", "Sign-in was cancelled.", true)),
        }))
    }

    /// Cancels before the local credential write starts; `result` then fails
    /// with `LOGIN_CANCELLED`.
    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::SeqCst);
    }
}

impl RemoteAccount {
    /// Starts a QR / browser sign-in with `provider_id` (default: the first
    /// QR-capable provider). Works without any app URL scheme: the account
    /// authorizes in the browser, this device polls for the result.
    pub async fn start_login(
        &self,
        provider_id: Option<&str>,
    ) -> Result<Arc<RemoteLogin>, RemoteConnectException> {
        let providers = self.login_providers().await?;
        let provider = match provider_id {
            None => providers.first().cloned(),
            Some(id) => providers.into_iter().find(|p| p.id == id),
        };
        let Some(provider) = provider else {
            return Err(RemoteConnectException {
                failure: Box::new(RemoteFailure::new(
                    "OAUTH_PROVIDER_UNAVAILABLE",
                    "No QR sign-in provider is available on this Server.",
                    false,
                )),
            });
        };
        let session = self
            .api
            .start_qr_login(&provider)
            .await
            .map_err(|e| RemoteConnectException {
                failure: Box::new(RemoteFailure::new(e.code, e.message, e.retryable)),
            })?;
        let expires_at_ms = now_ms() + session.expires_in.as_millis() as i64;
        let (tx, rx) = tokio::sync::oneshot::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let poller = LoginPoller {
            account: self.upgrade_account(),
            api: self.api.clone(),
            qr_id: session.qr_id.clone(),
            provider_id: provider.id.clone(),
            expires_at_ms,
            cancel: cancel.clone(),
            tx: std::sync::Mutex::new(Some(tx)),
        };
        let this = Arc::new(poller);
        tokio::spawn(async move {
            this.poll().await;
        });
        Ok(Arc::new(RemoteLogin {
            login_url: session.scan_url,
            provider_id: provider.id,
            expires_at_ms,
            result: rx,
            cancel,
        }))
    }
}

struct LoginPoller {
    account: std::sync::Weak<RemoteAccount>,
    api: Arc<RemoteServerApi>,
    qr_id: String,
    provider_id: String,
    expires_at_ms: i64,
    cancel: Arc<AtomicBool>,
    tx: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<Result<RemoteUser, RemoteConnectException>>>>,
}

impl LoginPoller {
    fn finish(&self, result: Result<RemoteUser, RemoteConnectException>) {
        if let Some(tx) = self.tx.lock().unwrap().take() {
            let _ = tx.send(result);
        }
    }

    async fn poll(self: Arc<Self>) {
        loop {
            if self.cancel.load(Ordering::SeqCst) || now_ms() >= self.expires_at_ms {
                self.finish(Err(RemoteConnectException {
                    failure: Box::new(RemoteFailure::new(
                        if self.cancel.load(Ordering::SeqCst) {
                            "LOGIN_CANCELLED"
                        } else {
                            "LOGIN_EXPIRED"
                        },
                        "The sign-in session expired.",
                        true,
                    )),
                }));
                return;
            }
            match self.api.poll_qr_login(&self.qr_id).await {
                Ok(QrPollResult::Pending) => {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
                Ok(QrPollResult::Expired) => {
                    self.finish(Err(RemoteConnectException {
                        failure: Box::new(RemoteFailure::new(
                            "LOGIN_EXPIRED",
                            "The sign-in session expired.",
                            true,
                        )),
                    }));
                    return;
                }
                Ok(QrPollResult::Complete { account_token }) => {
                    match self.api.account_me(&account_token).await {
                        Ok(account_name) => {
                            let registered = match self.account.upgrade() {
                                Some(account) => account
                                    .register_with_account_token(
                                        &account_token,
                                        &account_name,
                                        Some(&self.provider_id),
                                    )
                                    .await,
                                None => Err(RemoteConnectException {
                                    failure: Box::new(RemoteFailure::new(
                                        "LOGIN_CANCELLED",
                                        "Sign-in was cancelled.",
                                        true,
                                    )),
                                }),
                            };
                            self.finish(registered);
                        }
                        Err(error) => {
                            self.finish(Err(RemoteConnectException {
                                failure: Box::new(RemoteFailure::new(error.code, error.message, error.retryable)),
                            }));
                        }
                    }
                    return;
                }
                Err(error) if error.retryable => {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
                Err(error) => {
                    self.finish(Err(RemoteConnectException {
                        failure: Box::new(RemoteFailure::new(error.code, error.message, error.retryable)),
                    }));
                    return;
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Device pairing: scan the computer's code (upstream docs/device-pairing-v1.md)

/// A claimed pairing session: show `verification_code` until the person
/// typed it into the computer's Remote plugin; `result` completes once this
/// phone's credentials are stored and the Host key is pinned.
///
/// The phone never confirms for the computer. The code has one attempt: a
/// wrong one on the computer ends the session (`PAIRING_CODE_REJECTED`) and
/// the whole scan starts over.
pub struct RemotePairing {
    pub offer: crate::pairing::PairingOffer,
    pub mobile: crate::pairing::PairingDevice,
    pub verification_code: String,
    pub expires_at_ms: i64,
    result_tx: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<Result<RemotePairedHost, PairingException>>>>,
    result_rx: tokio::sync::Mutex<Option<tokio::sync::oneshot::Receiver<Result<RemotePairedHost, PairingException>>>>,
    cancel: Arc<AtomicBool>,
}

impl RemotePairing {
    /// Completes with the paired Host, or fails with [`PairingException`].
    pub async fn result(self: Arc<Self>) -> Result<RemotePairedHost, PairingException> {
        let rx = self.result_rx.lock().await.take();
        match rx {
            Some(rx) => rx
                .await
                .unwrap_or(Err(PairingException::new(
                    "PAIRING_CANCELLED",
                    "Pairing was cancelled on this phone.",
                ))),
            None => Err(PairingException::new(
                "PAIRING_CANCELLED",
                "Pairing was cancelled on this phone.",
            )),
        }
    }

    fn deliver(&self, result: Result<RemotePairedHost, PairingException>) {
        if let Some(tx) = self.result_tx.lock().unwrap().take() {
            let _ = tx.send(result);
        }
    }

    /// Cancels before the local credential write starts.
    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::SeqCst);
    }
}

/// The computer a finished pairing bound this phone to, and the account the
/// phone is now signed in to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemotePairedHost {
    pub user: RemoteUser,
    /// The Host from the scanned code (its key is pinned already).
    pub host: crate::pairing::PairingDevice,
}

impl RemoteAccount {
    /// Whether this Server pairs devices by scanning. A failed discovery
    /// throws; it never reads as "unsupported".
    pub async fn supports_pairing(&self) -> Result<bool, PairingException> {
        let capabilities = self
            .api
            .server_capabilities()
            .await
            .map_err(|e| PairingException::new(e.code, e.message))?;
        Ok(capabilities.device_pairing.as_deref() == Some(crate::pairing::DEVICE_PAIRING_PROTOCOL))
    }

    /// What a scanned code points at (read-only on the Server: it does not
    /// use up the claim). The code must belong to this account's Server;
    /// another fails with `PAIRING_SERVER_MISMATCH`.
    pub async fn resolve_pairing(
        &self,
        scan: &crate::pairing::PairingScan,
    ) -> Result<crate::pairing::PairingOffer, PairingException> {
        if scan.origin() != &self.server_url {
            return Err(PairingException {
                code: "PAIRING_SERVER_MISMATCH".into(),
                message: format!(
                    "The code belongs to {}, not {}.",
                    scan.origin(),
                    self.server_url
                ),
                origin: Some(Box::new(scan.origin().clone())),
            });
        }
        let capabilities = self
            .api
            .server_capabilities()
            .await
            .map_err(|e| PairingException::new(e.code, e.message))?;
        if capabilities.device_pairing.as_deref() != Some(crate::pairing::DEVICE_PAIRING_PROTOCOL) {
            return Err(PairingException::new(
                "PAIRING_UNSUPPORTED",
                "This Server does not pair devices by scanning.",
            ));
        }
        match scan {
            crate::pairing::PairingScan::Legacy { offer, .. } => Ok(offer.clone()),
            crate::pairing::PairingScan::Ticket { ticket, .. } => {
                if capabilities.device_pairing_qr.as_deref()
                    != Some(crate::pairing::DEVICE_PAIRING_QR_FORMAT)
                {
                    return Err(PairingException::new(
                        "PAIRING_UNSUPPORTED",
                        "This Server does not resolve short pairing codes.",
                    ));
                }
                let body = self.pairing_request(
                    || self.api.resolve_pairing(ticket),
                    now_ms() + 30_000,
                )
                .await?;
                crate::pairing::PairingOffer::parse(&serde_json::Value::Object(body), &self.server_url, Some(ticket), now_ms())
            }
        }
    }

    /// Claims `offer` with this phone's own device identity, once the person
    /// confirmed the computer on the phone. Returns the code to show; the
    /// phone then polls until the computer submitted it.
    pub async fn claim_pairing(
        &self,
        offer: &crate::pairing::PairingOffer,
        deepseek_user_id: Option<&str>,
    ) -> Result<Arc<RemotePairing>, PairingException> {
        if offer.origin != self.server_url {
            return Err(PairingException {
                code: "PAIRING_SERVER_MISMATCH".into(),
                message: "The session belongs to another Server.".into(),
                origin: Some(Box::new(offer.origin.clone())),
            });
        }
        self.restore().await;
        let identity = self.ensure_identity(false).await.map_err(|e| {
            PairingException::new("PAIRING_FAILED", e.failure.message)
        })?;
        let mobile = crate::pairing::PairingDevice {
            device_id: identity.device_id.clone(),
            name: identity.name.clone(),
            role: "client".into(),
            platform: identity.platform.clone(),
            identity_key: identity.public_key.clone(),
        };
        if mobile.device_id == offer.host.device_id || mobile.identity_key == offer.host.identity_key {
            return Err(PairingException::new(
                "PAIRING_IDENTITY_MISMATCH",
                "The computer and this phone share an identity.",
            ));
        }
        let private_key = crate::crypto::from_base64url(&identity.private_key)
            .map_err(|_| PairingException::new("INVALID_ARGUMENT", "identity key is invalid"))?;
        let proof = |path: &str, raw: &str| {
            crate::pairing::pairing_proof(
                &private_key,
                &offer.server_public_key,
                &offer.session_id,
                "mobile",
                path,
                raw,
            )
        };
        // One serialization; a lost response is recovered by resending
        // exactly these bytes, never by claiming again with other content.
        let raw = crate::pairing::pairing_claim_body(&offer.scan_secret, &mobile, deepseek_user_id)?;
        let path = offer.path("claim");
        let claim_proof = proof(&path, &raw)?;
        let claim_body = self
            .pairing_request(
                || self.api.pairing_post(&path, &raw, &claim_proof),
                offer.expires_at_ms,
            )
            .await?;
        let claim = crate::pairing::PairingClaim::parse(&serde_json::Value::Object(claim_body))?;
        let cancel_path = offer.path("mobile/cancel");
        let _cancel_proof = proof(&cancel_path, "{}")?;
        let (tx, rx) = tokio::sync::oneshot::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let pairing = Arc::new(RemotePairing {
            offer: offer.clone(),
            mobile,
            verification_code: claim.verification_code.clone(),
            expires_at_ms: claim.expires_at_ms,
            result_tx: std::sync::Mutex::new(Some(tx)),
            result_rx: tokio::sync::Mutex::new(Some(rx)),
            cancel: cancel.clone(),
        });
        let this = self.upgrade_account();
        let status_proof = proof(&offer.path("mobile/status"), "{}")?;
        let pairing_for_task = pairing.clone();
        tokio::spawn(async move {
            if let Some(account) = this.upgrade() {
                account
                    .follow_pairing(pairing_for_task, identity, status_proof, cancel)
                    .await;
            }
        });
        Ok(pairing)
    }

    async fn follow_pairing(
        &self,
        pairing: Arc<RemotePairing>,
        identity: Identity,
        status_proof: String,
        cancel: Arc<AtomicBool>,
    ) {
        let path = pairing.offer.path("mobile/status");
        // Results stay retrievable until `recover_until` (creation + 480 s).
        let mut deadline = pairing.offer.expires_at_ms + 300_000;
        let mut delay = self.pairing_poll_interval;
        let result = loop {
            tokio::time::sleep(delay).await;
            if cancel.load(Ordering::SeqCst) {
                break Err(PairingException::new(
                    "PAIRING_CANCELLED",
                    "Pairing was cancelled on this phone.",
                ));
            }
            if now_ms() > deadline + crate::pairing::PairingOffer::CLOCK_SKEW_MS {
                break Err(PairingException::new(
                    "PAIRING_EXPIRED",
                    "The pairing session expired.",
                ));
            }
            let body = match self.api.pairing_post(&path, "{}", &status_proof).await {
                Ok(body) => body,
                Err(error) => {
                    if error.code == "PAIRING_NOT_FOUND" {
                        break Err(PairingException::new(
                            "PAIRING_EXPIRED",
                            "The pairing session expired.",
                        ));
                    }
                    if !pairing_retryable(&error) {
                        break Err(PairingException::new(error.code, error.message));
                    }
                    delay = std::cmp::min(delay * 2, Duration::from_secs(15));
                    continue;
                }
            };
            delay = self.pairing_poll_interval;
            let status = match crate::pairing::PairingStatus::parse(
                &serde_json::Value::Object(body),
                &pairing.offer,
                &pairing.mobile,
                now_ms(),
            ) {
                Ok(status) => status,
                Err(e) => break Err(e),
            };
            if let Some(recover) = status.recover_until_ms {
                deadline = recover;
            }
            match status.state {
                crate::pairing::PairingState::Created
                | crate::pairing::PairingState::Claimed
                | crate::pairing::PairingState::Approved => continue,
                crate::pairing::PairingState::Completed => {
                    let Some(credentials) = status.credentials else {
                        break Err(PairingException::new(
                            "PAIRING_FAILED",
                            "The pairing completed without credentials.",
                        ));
                    };
                    let user = match self.commit_pairing(&identity, &credentials).await {
                        Ok(user) => user,
                        Err(e) => break Err(e),
                    };
                    if let Err(e) = self.pin_paired_host(&pairing.offer.host).await {
                        break Err(e);
                    }
                    break Ok(RemotePairedHost {
                        user,
                        host: pairing.offer.host.clone(),
                    });
                }
                crate::pairing::PairingState::Failed => {
                    let reason = status.failure_reason;
                    break Err(match reason.as_deref() {
                        None | Some("verification_failed") => PairingException::new(
                            "PAIRING_CODE_REJECTED",
                            "The computer submitted a wrong code.",
                        ),
                        Some(reason) => PairingException::new(
                            reason.to_string(),
                            format!("The Server refused the binding ({reason})."),
                        ),
                    });
                }
                crate::pairing::PairingState::Cancelled => {
                    break Err(PairingException::new(
                        "PAIRING_CANCELLED",
                        "The pairing was cancelled.",
                    ));
                }
                crate::pairing::PairingState::Expired => {
                    break Err(PairingException::new(
                        "PAIRING_EXPIRED",
                        "The pairing session expired.",
                    ));
                }
            }
        };
        pairing.deliver(result);
    }

    async fn commit_pairing(
        &self,
        identity: &Identity,
        credentials: &crate::pairing::PairingCredentials,
    ) -> Result<RemoteUser, PairingException> {
        self.restore().await;
        // Decide at the serialized commit point, from what is stored now.
        let stored_identity = self
            .secrets
            .read(&self.identity_key())
            .await
            .and_then(|text| serde_json::from_str::<Value>(&text).ok())
            .and_then(|json| Identity::from_json(&json).ok());
        let current = self.inner.lock().unwrap().identity.clone();
        if current.as_ref().map(|i| i.device_id.as_str()) != Some(identity.device_id.as_str())
            || stored_identity.as_ref().map(|i| i.device_id.as_str()) != Some(identity.device_id.as_str())
        {
            return Err(PairingException::new(
                "PAIRING_IDENTITY_MISMATCH",
                "This phone signed out or changed identity.",
            ));
        }
        let stored = self
            .secrets
            .read(&self.credentials_key())
            .await
            .and_then(|text| serde_json::from_str::<Value>(&text).ok())
            .and_then(|json| Credentials::from_json(&json).ok());
        let provider = match &stored {
            Some(stored)
                if stored.device_id == identity.device_id
                    && stored.refresh_token_expires_at_ms > now_ms() + 30_000 =>
            {
                if stored.account != credentials.account {
                    return Err(PairingException::new(
                        "PAIRING_ACCOUNT_CONFLICT",
                        "This phone is signed in to another account; its credentials are kept.",
                    ));
                }
                stored.provider.clone()
            }
            _ => Some("pairing".to_string()),
        };
        let saved = Credentials::from_tokens(
            &identity.device_id,
            &credentials.account,
            &credentials.tokens,
            provider.clone(),
        );
        self.save_credentials(saved).await;
        Ok(RemoteUser {
            account: credentials.account.clone(),
            device_id: identity.device_id.clone(),
            server_url: self.server_url.clone(),
            provider,
        })
    }

    /// Pins the Host key from the code the person confirmed, retrying the
    /// read and the save.
    async fn pin_paired_host(&self, host: &crate::pairing::PairingDevice) -> Result<(), PairingException> {
        for attempt in 1..=3 {
            match self.pin_host_once(host).await {
                Ok(()) => return Ok(()),
                Err(_) if attempt == 3 => {
                    return Err(PairingException::new(
                        "PAIRING_PIN_SAVE_FAILED",
                        "The computer key could not be stored on this phone; pair again.",
                    ));
                }
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(200 * attempt)).await;
                }
            }
        }
        unreachable!()
    }

    async fn pin_host_once(&self, host: &crate::pairing::PairingDevice) -> Result<(), ()> {
        let mut pins = self.load_pins().await;
        pins.insert(
            host.device_id.clone(),
            Pin {
                identity_key: host.identity_key.clone(),
                name: host.name.clone(),
                pinned_at_ms: now_ms(),
            },
        );
        self.save_pins(pins).await;
        Ok(())
    }

    /// Retries outages and rate limits with the same request until `until`;
    /// any other refusal is final.
    async fn pairing_request<F, Fut>(
        &self,
        mut send: F,
        until_ms: i64,
    ) -> Result<Map<String, Value>, PairingException>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<Map<String, Value>, RemoteApiException>>,
    {
        let mut delay = Duration::from_secs(1);
        loop {
            match send().await {
                Ok(body) => return Ok(body),
                Err(error) => {
                    if !pairing_retryable(&error) || now_ms() + delay.as_millis() as i64 > until_ms {
                        return Err(PairingException::new(error.code, error.message));
                    }
                }
            }
            tokio::time::sleep(delay).await;
            if delay < Duration::from_secs(8) {
                delay *= 2;
            }
        }
    }
}

fn pairing_retryable(error: &RemoteApiException) -> bool {
    error.retryable || error.code == "CONNECTION_FAILED" || error.status == Some(429) || error.status == Some(503)
}
