//! Encrypted session backup store.

use dsh_remote::backup_store::*;
use dsh_remote::secret_store::MemorySecretStore;
use dsh_remote::session_transfer::SessionTransferData;

fn backup(id: &str) -> SessionBackup {
    SessionBackup {
        id: id.into(),
        source: BackupPeer {
            server: "https://relay.example".into(),
            host_id: "h1".into(),
            host_name: "Desktop".into(),
            fingerprint: "fp".into(),
            device_id: "d1".into(),
        },
        workspace_id: "w1".into(),
        session_id: "s1".into(),
        title: "Chat".into(),
        through_seq: 42,
        created_at_ms: 1700000000000,
        total_bytes: 5,
        sha256: "abc".into(),
    }
}

#[tokio::test]
async fn add_read_delete_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let secrets = MemorySecretStore::new();
    let store = SessionBackupStore::open(dir.path(), &secrets).await.unwrap();
    let data = SessionTransferData {
        gzip_bytes: b"hello".to_vec(),
        total_bytes: 5,
        sha256: "abc".into(),
    };
    store.add(backup("b1"), &data).await.unwrap();
    assert_eq!(store.backups().len(), 1);
    let read = store.read(&backup("b1")).await.unwrap();
    assert_eq!(read.gzip_bytes, b"hello");
    assert_eq!(read.sha256, "abc");
    store.delete(&backup("b1")).await.unwrap();
    assert!(store.backups().is_empty());
}

#[tokio::test]
async fn reopen_reads_catalog() {
    let dir = tempfile::tempdir().unwrap();
    let secrets = MemorySecretStore::new();
    {
        let store = SessionBackupStore::open(dir.path(), &secrets).await.unwrap();
        let data = SessionTransferData {
            gzip_bytes: b"payload".to_vec(),
            total_bytes: 7,
            sha256: "def".into(),
        };
        store.add(backup("b1"), &data).await.unwrap();
    }
    let store = SessionBackupStore::open(dir.path(), &secrets).await.unwrap();
    assert_eq!(store.backups().len(), 1);
    let read = store.read(&store.backups()[0]).await.unwrap();
    assert_eq!(read.gzip_bytes, b"payload");
}

#[tokio::test]
async fn missing_key_with_catalog_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let secrets = MemorySecretStore::new();
    let store = SessionBackupStore::open(dir.path(), &secrets).await.unwrap();
    let data = SessionTransferData {
        gzip_bytes: b"x".to_vec(),
        total_bytes: 1,
        sha256: "a".into(),
    };
    store.add(backup("b1"), &data).await.unwrap();
    // A fresh secret store (lost key) must not silently regenerate.
    let fresh = MemorySecretStore::new();
    assert!(SessionBackupStore::open(dir.path(), &fresh)
        .await
        .is_err());
}

#[test]
fn backup_peer_identity() {
    let peer = BackupPeer {
        server: "s".into(),
        host_id: "h".into(),
        host_name: "N".into(),
        fingerprint: "f".into(),
        device_id: "d".into(),
    };
    assert_eq!(peer.host_identity(), r#"["s","h","f"]"#);
    assert_eq!(peer.identity(), r#"["s","h","f","d"]"#);
}

#[test]
fn restore_pending_and_completed() {
    let restore = BackupRestore {
        backup_id: "b1".into(),
        target: BackupPeer {
            server: "s".into(),
            host_id: "h".into(),
            host_name: "N".into(),
            fingerprint: "f".into(),
            device_id: "d".into(),
        },
        workspace_id: "w".into(),
        batch_id: "batch".into(),
        request_id: "req".into(),
        session_id: None,
        partial_session_id: None,
        workspace_attached: None,
    };
    assert!(restore.pending());
    let done = restore.completed(&dsh_remote::session_transfer::SessionImportResult {
        session_id: "s9".into(),
        workspace_attached: true,
    });
    assert!(!done.pending());
    assert_eq!(done.session_id.as_deref(), Some("s9"));
}
