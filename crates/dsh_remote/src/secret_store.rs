//! Pluggable secret storage for device identity, tokens and Host pins.
//!
//! Key-value store for secrets. The app backs it with
//! `flutter_secure_storage` (Android Keystore); tests use
//! [`MemorySecretStore`].
//!
//! Values are JSON strings; keys look like
//! `dsh_remote.v1.<serverScope>.identity`. `write` must be atomic per key
//! (a refresh-token rotation is persisted with a single write).
use async_trait::async_trait;
use std::collections::HashMap;
use std::sync::Mutex;

#[async_trait]
pub trait SecretStore: Send + Sync {
    async fn read(&self, key: &str) -> Option<String>;
    async fn write(&self, key: &str, value: &str);
    async fn delete(&self, key: &str);
}

/// In-memory [`SecretStore`] (tests, CLI probes).
#[derive(Default)]
pub struct MemorySecretStore {
    values: Mutex<HashMap<String, String>>,
}

impl MemorySecretStore {
    pub fn new() -> Self {
        MemorySecretStore {
            values: Mutex::new(HashMap::new()),
        }
    }

    pub fn with(initial: HashMap<String, String>) -> Self {
        MemorySecretStore {
            values: Mutex::new(initial),
        }
    }
}

#[async_trait]
impl SecretStore for MemorySecretStore {
    async fn read(&self, key: &str) -> Option<String> {
        self.values.lock().unwrap().get(key).cloned()
    }

    async fn write(&self, key: &str, value: &str) {
        self.values
            .lock()
            .unwrap()
            .insert(key.to_string(), value.to_string());
    }

    async fn delete(&self, key: &str) {
        self.values.lock().unwrap().remove(key);
    }
}
