//! One logical connection owns a route. Cold opens wait for earlier cache
//! writes; a late close from a retired connection cannot erase a newer
//! route. Ported from `packages/dsh_remote`'s `account/gateway_cache.dart`.
//!
//! The cache key is `dsh_remote.v1.gateway.<sha256(origin, account,
//! deviceId, hostId)>`; entries live for 5 minutes and are only hints —
//! discovery remains authoritative.

use crate::secret_store::SecretStore;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use url::Url;

const GATEWAY_CACHE_TTL: Duration = Duration::from_secs(300);

/// A cached gateway origin for one (account, device, host) triple.
pub struct GatewayRouteCache {
    store: Arc<dyn SecretStore>,
    key: String,
    owner: Arc<()>,
    stored: std::sync::atomic::AtomicBool,
    migrated: std::sync::atomic::AtomicBool,
    gateway: Mutex<Option<Url>>,
}

impl GatewayRouteCache {
    pub fn new(
        store: Arc<dyn SecretStore>,
        server_origin: &str,
        account: &str,
        device_id: &str,
        host_id: &str,
    ) -> Self {
        let scope = serde_json::to_string(&json!([server_origin, account, device_id, host_id])).unwrap();
        let digest = Sha256::digest(scope.as_bytes());
        let key = format!(
            "dsh_remote.v1.gateway.{}",
            digest.iter().map(|b| format!("{b:02x}")).collect::<String>()
        );
        GatewayRouteCache {
            store,
            key,
            owner: Arc::new(()),
            stored: std::sync::atomic::AtomicBool::new(false),
            migrated: std::sync::atomic::AtomicBool::new(false),
            gateway: Mutex::new(None),
        }
    }

    pub fn gateway(&self) -> Option<Url> {
        self.gateway.lock().unwrap().clone()
    }

    pub fn set_gateway(&self, gateway: Url) {
        *self.gateway.lock().unwrap() = Some(gateway);
    }

    /// Loads a fresh cached origin, or `None` when absent, stale, or
    /// unparseable. Route hints are optional; discovery remains authoritative.
    pub async fn load(&self) -> Option<Url> {
        let text = self.store.read(&self.key).await?;
        let value: Value = serde_json::from_str(&text).ok()?;
        let saved_at = value.get("savedAt")?.as_i64()?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        let age = now - saved_at;
        if age < 0 || age >= GATEWAY_CACHE_TTL.as_millis() as i64 {
            return None;
        }
        let origin = value.get("origin")?.as_str()?;
        let parsed = Url::parse(origin).ok()?;
        self.stored
            .store(true, std::sync::atomic::Ordering::SeqCst);
        Some(parsed)
    }

    /// Caches the current gateway origin. Cache hits never extend the
    /// deadline.
    pub fn remember(&self) {
        if self.stored.load(std::sync::atomic::Ordering::SeqCst)
            || self.migrated.load(std::sync::atomic::Ordering::SeqCst)
        {
            return;
        }
        let Some(gateway) = self.gateway() else {
            return;
        };
        self.stored
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let store = self.store.clone();
        let key = self.key.clone();
        let value = json!({
            "origin": gateway.origin().ascii_serialization(),
            "savedAt": SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0),
        })
        .to_string();
        tokio::spawn(async move {
            store.write(&key, &value).await;
        });
    }

    pub fn rediscover(&self) {
        self.migrated
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self.invalidate();
    }

    pub fn invalidate(&self) {
        if !self.stored.swap(false, std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        let store = self.store.clone();
        let key = self.key.clone();
        tokio::spawn(async move {
            store.delete(&key).await;
        });
    }

    pub fn owner(&self) -> Arc<()> {
        self.owner.clone()
    }
}
