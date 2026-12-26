//! Flutter-facing bridge over `dsh_client` and `dsh_remote`.
//!
//! This crate is the `flutter_rust_bridge` entry point for the Rust rewrite
//! of `dsh-Go`. The Flutter app keeps its UI and calls into here for the
//! protocol client, remote transport and domain APIs; the Rust core is the
//! single source of truth for wire behavior.
//!
//! Until the full `flutter_rust_bridge` codegen is wired into the app, this
//! crate exposes the same surface as plain async Rust functions over JSON
//! values, so the bridge can be tested and driven from a Dart FFI shim.
//! The entry points below mirror the Dart `DshClient` / `RemoteAccount`
//! extension surface one-for-one.

use dsh_client::DshClient;
use dsh_core::carrier::MuxOptions;
use dsh_core::connection::DshConnection;
use dsh_remote::remote_account::{RemoteAccount, RemoteHost};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

/// Opens a local-engine client over HTTP + WebSocket.
pub fn connect_local(origin: &str, token: &str) -> Result<Arc<DshClient>, String> {
    let base = url::Url::parse(origin).map_err(|e| e.to_string())?;
    let authority = base.host_str().unwrap_or("").to_string();
    let connection = DshConnection::new(
        base,
        None,
        Some(dsh_core::connection::DshCookie {
            name: "dsh_token".into(),
            value: token.into(),
            authority,
            expires_at_ms: None,
        }),
        Duration::from_secs(10),
        Duration::from_secs(30),
    )
    .map_err(|e| e.to_string())?;
    Ok(Arc::new(DshClient::new(Arc::new(connection), MuxOptions::default())))
}

/// Lists sessions as JSON (`SessionSummary` rows).
pub async fn list_sessions(client: &DshClient) -> Result<Value, String> {
    let sessions = client.list_sessions().await.map_err(|e| e.to_string())?;
    Ok(json!(sessions
        .iter()
        .map(|s| json!({
            "id": s.session_id,
            "title": s.title(),
            "running": s.running,
        }))
        .collect::<Vec<_>>()))
}

/// Sends a prompt and returns the `requestId` for optimistic echo.
pub async fn prompt(client: &DshClient, session_id: &str, text: &str) -> Result<String, String> {
    client
        .prompt(
            session_id,
            text,
            &[],
            &[],
            None,
            dsh_client::model::PromptMode::Queue,
            None,
        )
        .await
        .map_err(|e| e.to_string())
}

/// Opens a remote account (identity + credentials + pins).
pub fn open_remote_account(
    secrets: Arc<dyn dsh_remote::secret_store::SecretStore>,
    server_url: Option<&str>,
    device_name: &str,
    platform: &str,
    client_version: &str,
) -> Result<Arc<RemoteAccount>, String> {
    RemoteAccount::new(secrets, server_url, device_name.into(), platform.into(), client_version.into())
        .map_err(|e| e.to_string())
}

/// Lists hosts for a remote account.
pub async fn list_hosts(account: &RemoteAccount) -> Result<Value, String> {
    let hosts = account.list_hosts().await.map_err(|e| e.to_string())?;
    Ok(json!(hosts
        .iter()
        .map(|h| json!({
            "id": h.id,
            "name": h.name,
            "online": h.online,
        }))
        .collect::<Vec<_>>()))
}

/// Convenience: connect over the encrypted remote tunnel (relay path).
pub async fn connect_remote(
    account: &RemoteAccount,
    host: &RemoteHost,
    timeout: Duration,
) -> Result<Arc<DshClient>, String> {
    let carrier = account
        .connect_host(host, None, timeout)
        .await
        .map_err(|e| e.to_string())?;
    Ok(Arc::new(DshClient::with_carrier(carrier, MuxOptions::default())))
}
