//! Encrypted catalog and gzip blobs in application-private storage. The
//! random AES key lives in the platform secret store, never beside the files.
//! Ported from `app/lib/remote/session_backup/backup_store.dart`.
//!
//! Files are `catalog.enc` and `<id>.enc`, each AES-256-GCM
//! (`nonce || ciphertext || tag`, 12-byte nonce, 16-byte tag), written
//! through a `.tmp` rename so a crash never leaves a half-written blob.

use crate::secret_store::SecretStore;
use crate::session_transfer::{SessionImportResult, SessionTransferData};
use aes_gcm::{aead::Aead, Aes256Gcm, KeyInit, Nonce};
use rand::RngCore;
use base64::Engine as _;
use serde_json::{json, Map, Value};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn new_backup_id() -> String {
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupPeer {
    pub server: String,
    pub host_id: String,
    pub host_name: String,
    pub fingerprint: String,
    pub device_id: String,
}

impl BackupPeer {
    pub fn from_json(json: &Map<String, Value>) -> Self {
        let get = |key: &str| json.get(key).and_then(Value::as_str).unwrap_or("").to_string();
        BackupPeer {
            server: get("server"),
            host_id: get("hostId"),
            host_name: get("hostName"),
            fingerprint: get("fingerprint"),
            device_id: get("deviceId"),
        }
    }

    pub fn host_identity(&self) -> String {
        serde_json::to_string(&[&self.server, &self.host_id, &self.fingerprint]).unwrap()
    }

    /// A pending commit may only be queried with its original device and Host.
    pub fn identity(&self) -> String {
        serde_json::to_string(&[
            &self.server,
            &self.host_id,
            &self.fingerprint,
            &self.device_id,
        ])
        .unwrap()
    }

    pub fn to_json(&self) -> Map<String, Value> {
        json!({
            "server": self.server,
            "hostId": self.host_id,
            "hostName": self.host_name,
            "fingerprint": self.fingerprint,
            "deviceId": self.device_id,
        })
        .as_object()
        .unwrap()
        .clone()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionBackup {
    pub id: String,
    pub source: BackupPeer,
    pub workspace_id: String,
    pub session_id: String,
    pub title: String,
    pub through_seq: i64,
    pub created_at_ms: i64,
    pub total_bytes: i64,
    pub sha256: String,
}

impl SessionBackup {
    pub fn from_json(json: &Map<String, Value>) -> Self {
        let get = |key: &str| json.get(key).and_then(Value::as_str).unwrap_or("").to_string();
        let source = json
            .get("source")
            .and_then(|v| v.as_object())
            .map(BackupPeer::from_json)
            .unwrap_or(BackupPeer {
                server: String::new(),
                host_id: String::new(),
                host_name: String::new(),
                fingerprint: String::new(),
                device_id: String::new(),
            });
        let created_at_ms = json
            .get("createdAt")
            .and_then(Value::as_str)
            .and_then(parse_iso_ms)
            .unwrap_or(0);
        SessionBackup {
            id: get("id"),
            source,
            workspace_id: get("workspaceId"),
            session_id: get("sessionId"),
            title: get("title"),
            through_seq: json.get("throughSeq").and_then(Value::as_i64).unwrap_or(0),
            created_at_ms,
            total_bytes: json.get("totalBytes").and_then(Value::as_i64).unwrap_or(0),
            sha256: get("sha256"),
        }
    }

    pub fn to_json(&self) -> Map<String, Value> {
        json!({
            "id": self.id,
            "source": Value::Object(self.source.to_json()),
            "workspaceId": self.workspace_id,
            "sessionId": self.session_id,
            "title": self.title,
            "throughSeq": self.through_seq,
            "createdAt": iso_from_ms(self.created_at_ms),
            "formatVersion": 1,
            "totalBytes": self.total_bytes,
            "sha256": self.sha256,
        })
        .as_object()
        .unwrap()
        .clone()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupRestore {
    pub backup_id: String,
    pub target: BackupPeer,
    pub workspace_id: String,
    pub batch_id: String,
    pub request_id: String,
    pub session_id: Option<String>,
    /// The Host created a session, but its history still needs manual
    /// verification.
    pub partial_session_id: Option<String>,
    pub workspace_attached: Option<bool>,
}

impl BackupRestore {
    pub fn from_json(json: &Map<String, Value>) -> Self {
        let get = |key: &str| json.get(key).and_then(Value::as_str).unwrap_or("").to_string();
        BackupRestore {
            backup_id: get("backupId"),
            target: json
                .get("target")
                .and_then(|v| v.as_object())
                .map(BackupPeer::from_json)
                .unwrap_or(BackupPeer {
                    server: String::new(),
                    host_id: String::new(),
                    host_name: String::new(),
                    fingerprint: String::new(),
                    device_id: String::new(),
                }),
            workspace_id: get("workspaceId"),
            batch_id: get("batchId"),
            request_id: get("requestId"),
            session_id: json.get("sessionId").and_then(Value::as_str).map(str::to_string),
            partial_session_id: json
                .get("partialSessionId")
                .and_then(Value::as_str)
                .map(str::to_string),
            workspace_attached: json.get("workspaceAttached").and_then(Value::as_bool),
        }
    }

    pub fn pending(&self) -> bool {
        self.session_id.is_none()
    }

    pub fn partial_failure(&self, code: &str, session_id: Option<&str>) -> Option<BackupRestore> {
        if code == "SESSION_TRANSFER_WRITE_FAILED" {
            if let Some(id) = session_id.filter(|s| !s.trim().is_empty()) {
                return Some(BackupRestore {
                    backup_id: self.backup_id.clone(),
                    target: self.target.clone(),
                    workspace_id: self.workspace_id.clone(),
                    batch_id: self.batch_id.clone(),
                    request_id: self.request_id.clone(),
                    session_id: None,
                    partial_session_id: Some(id.to_string()),
                    workspace_attached: None,
                });
            }
        }
        None
    }

    pub fn completed(&self, result: &SessionImportResult) -> BackupRestore {
        BackupRestore {
            backup_id: self.backup_id.clone(),
            target: self.target.clone(),
            workspace_id: self.workspace_id.clone(),
            batch_id: self.batch_id.clone(),
            request_id: self.request_id.clone(),
            session_id: Some(result.session_id.clone()),
            partial_session_id: None,
            workspace_attached: Some(result.workspace_attached),
        }
    }

    pub fn to_json(&self) -> Map<String, Value> {
        let mut map = json!({
            "backupId": self.backup_id,
            "target": Value::Object(self.target.to_json()),
            "workspaceId": self.workspace_id,
            "batchId": self.batch_id,
            "requestId": self.request_id,
            "sessionId": self.session_id,
            "workspaceAttached": self.workspace_attached,
        })
        .as_object()
        .unwrap()
        .clone();
        if let Some(partial) = &self.partial_session_id {
            map.insert("partialSessionId".into(), Value::String(partial.clone()));
        }
        map
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupError(pub String);

impl std::fmt::Display for BackupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for BackupError {}

pub struct SessionBackupStore {
    directory: PathBuf,
    key: [u8; 32],
    inner: Mutex<Inner>,
}

struct Inner {
    backups: Vec<SessionBackup>,
    restores: Vec<BackupRestore>,
}

const KEY_NAME: &str = "session_backup.v1.key";

impl SessionBackupStore {
    pub async fn open(
        directory: &Path,
        secrets: &dyn SecretStore,
    ) -> Result<Self, BackupError> {
        tokio::fs::create_dir_all(directory)
            .await
            .map_err(|e| BackupError(format!("create backup dir: {e}")))?;
        let catalog = directory.join("catalog.enc");
        let catalog_bytes = match tokio::fs::read(&catalog).await {
            Ok(bytes) => Some(bytes),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(BackupError(format!("read catalog: {e}"))),
        };
        let mut encoded = secrets.read(KEY_NAME).await;
        if encoded.is_none() {
            // Do not replace a lost key and make existing backups look empty.
            if catalog_bytes.is_some() {
                return Err(BackupError("BACKUP_KEY_MISSING".into()));
            }
            let mut key = [0u8; 32];
            rand::thread_rng().fill_bytes(&mut key);
            let encoded_value = base64::engine::general_purpose::STANDARD.encode(key);
            secrets.write(KEY_NAME, &encoded_value).await;
            encoded = Some(encoded_value);
        }
        let key_bytes = base64::engine::general_purpose::STANDARD
            .decode(encoded.unwrap())
            .map_err(|e| BackupError(format!("decode backup key: {e}")))?;
        if key_bytes.len() != 32 {
            return Err(BackupError("BACKUP_KEY_INVALID".into()));
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&key_bytes);
        let store = SessionBackupStore {
            directory: directory.to_path_buf(),
            key,
            inner: Mutex::new(Inner {
                backups: Vec::new(),
                restores: Vec::new(),
            }),
        };
        if let Some(bytes) = catalog_bytes {
            let plain = store.decrypt(&bytes)?;
            let json: Value = serde_json::from_slice(&plain)
                .map_err(|e| BackupError(format!("decode catalog: {e}")))?;
            if json.get("version").and_then(Value::as_i64) != Some(1) {
                return Err(BackupError("BACKUP_FORMAT_UNSUPPORTED".into()));
            }
            let mut inner = store.inner.lock().unwrap();
            inner.backups = json
                .get("backups")
                .and_then(|v| v.as_array())
                .map(|list| {
                    list.iter()
                        .filter_map(|v| v.as_object().map(SessionBackup::from_json))
                        .collect()
                })
                .unwrap_or_default();
            inner.restores = json
                .get("restores")
                .and_then(|v| v.as_array())
                .map(|list| {
                    list.iter()
                        .filter_map(|v| v.as_object().map(BackupRestore::from_json))
                        .collect()
                })
                .unwrap_or_default();
        }
        Ok(store)
    }

    pub fn backups(&self) -> Vec<SessionBackup> {
        self.inner.lock().unwrap().backups.clone()
    }

    pub fn restores(&self) -> Vec<BackupRestore> {
        self.inner.lock().unwrap().restores.clone()
    }

    fn encrypt(&self, plaintext: &[u8]) -> Vec<u8> {
        let cipher = Aes256Gcm::new_from_slice(&self.key).unwrap();
        let mut nonce = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce);
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce), plaintext)
            .expect("AES-GCM encrypt");
        let mut out = Vec::with_capacity(12 + ciphertext.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ciphertext);
        out
    }

    fn decrypt(&self, bytes: &[u8]) -> Result<Vec<u8>, BackupError> {
        if bytes.len() < 12 + 16 {
            return Err(BackupError("backup blob too short".into()));
        }
        let cipher = Aes256Gcm::new_from_slice(&self.key).unwrap();
        cipher
            .decrypt(Nonce::from_slice(&bytes[..12]), &bytes[12..])
            .map_err(|_| BackupError("backup decryption failed".into()))
    }

    async fn write_encrypted(&self, name: &str, bytes: &[u8]) -> Result<(), BackupError> {
        let temporary = self.directory.join(format!("{name}.tmp"));
        let target = self.directory.join(name);
        let encrypted = self.encrypt(bytes);
        if let Err(e) = tokio::fs::write(&temporary, &encrypted).await {
            let _ = tokio::fs::remove_file(&temporary).await;
            return Err(BackupError(format!("write {name}: {e}")));
        }
        if let Err(e) = tokio::fs::rename(&temporary, &target).await {
            let _ = tokio::fs::remove_file(&temporary).await;
            return Err(BackupError(format!("rename {name}: {e}")));
        }
        Ok(())
    }

    async fn save(
        &self,
        backups: Vec<SessionBackup>,
        restores: Vec<BackupRestore>,
    ) -> Result<(), BackupError> {
        let catalog = json!({
            "version": 1,
            "backups": backups.iter().map(|b| Value::Object(b.to_json())).collect::<Vec<_>>(),
            "restores": restores.iter().map(|r| Value::Object(r.to_json())).collect::<Vec<_>>(),
        });
        self.write_encrypted("catalog.enc", serde_json::to_string(&catalog).unwrap().as_bytes())
            .await?;
        let mut inner = self.inner.lock().unwrap();
        inner.backups = backups;
        inner.restores = restores;
        Ok(())
    }

    pub async fn add(
        &self,
        backup: SessionBackup,
        data: &SessionTransferData,
    ) -> Result<(), BackupError> {
        let blob = self.directory.join(format!("{}.enc", backup.id));
        let existed = tokio::fs::try_exists(&blob).await.unwrap_or(false);
        self.write_encrypted(&format!("{}.enc", backup.id), &data.gzip_bytes)
            .await?;
        let mut inner = self.inner.lock().unwrap();
        let mut backups = vec![backup.clone()];
        backups.extend(inner.backups.iter().cloned());
        let restores = inner.restores.clone();
        drop(inner);
        if let Err(e) = self.save(backups, restores).await {
            // Only this newly created payload is waiting for its first
            // catalog entry.
            if !existed {
                let _ = tokio::fs::remove_file(&blob).await;
            }
            return Err(e);
        }
        Ok(())
    }

    pub async fn read(&self, backup: &SessionBackup) -> Result<SessionTransferData, BackupError> {
        let bytes = tokio::fs::read(self.directory.join(format!("{}.enc", backup.id)))
            .await
            .map_err(|e| BackupError(format!("read backup: {e}")))?;
        Ok(SessionTransferData {
            gzip_bytes: self.decrypt(&bytes)?,
            total_bytes: backup.total_bytes.max(0) as usize,
            sha256: backup.sha256.clone(),
        })
    }

    pub async fn save_restore(&self, restore: BackupRestore) -> Result<(), BackupError> {
        let inner = self.inner.lock().unwrap();
        let backups = inner.backups.clone();
        let mut restores = vec![restore.clone()];
        restores.extend(
            inner
                .restores
                .iter()
                .filter(|r| r.request_id != restore.request_id)
                .cloned(),
        );
        drop(inner);
        self.save(backups, restores).await
    }

    pub async fn forget_restore(&self, restore: &BackupRestore) -> Result<(), BackupError> {
        let inner = self.inner.lock().unwrap();
        let backups = inner.backups.clone();
        let restores: Vec<_> = inner
            .restores
            .iter()
            .filter(|r| r.request_id != restore.request_id)
            .cloned()
            .collect();
        drop(inner);
        self.save(backups, restores).await
    }

    pub async fn delete(&self, backup: &SessionBackup) -> Result<(), BackupError> {
        // Remove the published entry first; an interrupted delete leaves
        // only an encrypted orphan, never a catalog entry whose file is
        // already missing.
        let inner = self.inner.lock().unwrap();
        let backups: Vec<_> = inner.backups.iter().filter(|b| b.id != backup.id).cloned().collect();
        let restores: Vec<_> = inner
            .restores
            .iter()
            .filter(|r| r.backup_id != backup.id)
            .cloned()
            .collect();
        drop(inner);
        self.save(backups, restores).await?;
        let file = self.directory.join(format!("{}.enc", backup.id));
        if tokio::fs::try_exists(&file).await.unwrap_or(false) {
            tokio::fs::remove_file(&file)
                .await
                .map_err(|e| BackupError(format!("delete backup: {e}")))?;
        }
        Ok(())
    }
}

fn parse_iso_ms(text: &str) -> Option<i64> {
    // RFC 3339 / ISO 8601 to epoch ms (the store only ever writes
    // `iso_from_ms` output, but accept the common UTC forms).
    let (date, time) = text.split_once('T')?;
    let mut d = date.split('-');
    let year: i64 = d.next()?.parse().ok()?;
    let month: i64 = d.next()?.parse().ok()?;
    let day: i64 = d.next()?.parse().ok()?;
    let time = time.strip_suffix('Z').unwrap_or(time);
    let mut t = time.split(':');
    let hour: i64 = t.next()?.parse().ok()?;
    let minute: i64 = t.next()?.parse().ok()?;
    let second: f64 = t.next()?.parse().ok()?;
    let days = days_from_civil(year, month, day);
    Some(((days * 86_400 + hour * 3_600 + minute * 60) * 1000 + (second * 1000.0) as i64))
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn iso_from_ms(ms: i64) -> String {
    let days = ms.div_euclid(86_400_000);
    let rem = ms.rem_euclid(86_400_000);
    let (year, month, day) = civil_from_days(days);
    let (hour, minute, second) = (
        rem / 3_600_000,
        (rem % 3_600_000) / 60_000,
        (rem % 60_000) / 1000,
    );
    let milli = rem % 1000;
    if milli == 0 {
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
    } else {
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{milli:03}Z")
    }
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (if month <= 2 { y + 1 } else { y }, month, day)
}

pub fn _unused(_: HashSet<String>) {}
