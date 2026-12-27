//! Flutter-facing bridge over `dsh_client` and `dsh_remote`.
//!
//! This crate is the `flutter_rust_bridge` entry point for the Rust rewrite
//! of `dsh-Go`. The Flutter app keeps its UI and calls into here for the
//! protocol client, remote transport and domain APIs; the Rust core is the
//! single source of truth for wire behavior.
//!
//! `DshClient` and `RemoteAccount` cross the bridge as opaque handles
//! (`#[frb(opaque)]`), so the generated Dart code holds them as
//! `RustOpaque` values and passes them back to the `#[frb]` functions.
//! Secrets live in the bridge process's in-memory store; the Flutter app
//! persists them with `flutter_secure_storage` and re-seeds them on
//! launch (see `FLUTTER_INTEGRATION.md`).
//!
//! Generate the Dart side with:
//!
//! ```sh
//! flutter_rust_bridge_codegen generate \
//!   --config-file crates/dsh_bridge/flutter_rust_bridge.yaml
//! ```
//!
//! Then build the `cdylib` for the target platform and drop it into the
//! Flutter app's `assets`.

use dsh_client::DshClient;
use dsh_core::carrier::MuxOptions;
use dsh_core::connection::DshConnection;
use dsh_remote::remote_account::{RemoteAccount, RemoteHost};
use dsh_remote::secret_store::MemorySecretStore;
use flutter_rust_bridge::frb;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

pub mod api {
    use super::*;
    use flutter_rust_bridge::frb;

    #[frb(opaque)]
    pub struct BridgeClient(pub Arc<DshClient>);

    #[frb(opaque)]
    pub struct BridgeAccount(pub Arc<RemoteAccount>);

/// Opens a local-engine client over HTTP + WebSocket.
#[frb]
pub fn connect_local(origin: &str, token: &str) -> Result<BridgeClient, String> {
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
    Ok(BridgeClient(Arc::new(DshClient::new(
        Arc::new(connection),
        MuxOptions::default(),
    ))))
}

/// Lists sessions as JSON (`SessionSummary` rows).
#[frb]
pub async fn list_sessions(client: &BridgeClient) -> Result<Value, String> {
    let sessions = client.0.list_sessions().await.map_err(|e| e.to_string())?;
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
#[frb]
pub async fn prompt(
    client: &BridgeClient,
    session_id: &str,
    text: &str,
) -> Result<String, String> {
    client
        .0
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

/// Opens a remote account (identity + credentials + pins) over the
/// bridge's in-memory secret store.
#[frb]
pub fn open_remote_account(
    server_url: Option<&str>,
    device_name: &str,
    platform: &str,
    client_version: &str,
) -> Result<BridgeAccount, String> {
    RemoteAccount::new(
        Arc::new(MemorySecretStore::new()),
        server_url,
        device_name.into(),
        platform.into(),
        client_version.into(),
    )
    .map(BridgeAccount)
    .map_err(|e| e.to_string())
}

/// Lists hosts for a remote account.
#[frb]
pub async fn list_hosts(account: &BridgeAccount) -> Result<Value, String> {
    let hosts = account.0.list_hosts().await.map_err(|e| e.to_string())?;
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
#[frb]
pub async fn connect_remote(
    account: &BridgeAccount,
    host: &RemoteHost,
    timeout: Duration,
) -> Result<BridgeClient, String> {
    let carrier = account
        .0
        .connect_host(host, None, timeout)
        .await
        .map_err(|e| e.to_string())?;
    Ok(BridgeClient(Arc::new(DshClient::with_carrier(
        carrier,
        MuxOptions::default(),
    ))))
}
}
