//! `RemoteServerApi` against a scripted HTTP Server: URL normalization,
//! OAuth discovery, password login, device registration, token refresh,
//! host listing and error mapping.

use dsh_remote::server_api::*;
use std::time::Duration;

async fn serve(handler: impl Fn(&str, &str, Option<String>) -> (u16, String) + Send + Sync + 'static) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let handler = std::sync::Arc::new(handler);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let handler = handler.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&chunk[..n]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let head = String::from_utf8_lossy(&buf).to_string();
                let first = head.lines().next().unwrap_or("");
                let parts: Vec<&str> = first.split_whitespace().collect();
                let (method, path) = (parts.first().copied().unwrap_or(""), parts.get(1).copied().unwrap_or(""));
                let auth = head
                    .lines()
                    .find(|l| l.to_lowercase().starts_with("authorization:"))
                    .map(|l| l.split(':').nth(1).unwrap_or("").trim().to_string());
                let (status, body) = handler(method, path, auth);
                let response = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
            });
        }
    });
    format!("http://{addr}")
}

fn api(url: &str) -> RemoteServerApi {
    RemoteServerApi::new(url, Duration::from_secs(5)).unwrap()
}

#[tokio::test]
async fn normalize_server_url_rules() {
    assert_eq!(
        normalize_server_url("dsh.r2049.cn").unwrap().to_string(),
        "https://dsh.r2049.cn/"
    );
    assert_eq!(
        normalize_server_url("http://127.0.0.1:8080/").unwrap().to_string(),
        "http://127.0.0.1:8080/"
    );
    assert!(normalize_server_url("http://example.com").is_err());
    assert!(normalize_server_url("https://example.com/path").is_err());
}

#[tokio::test]
async fn health_and_oauth_providers() {
    let url = serve(|method, path, _| match (method, path) {
        ("GET", "/health") => (200, r#"{"status":"ok"}"#.into()),
        ("GET", "/api/v1/auth/oauth/providers") => (
            200,
            r#"{"items":[{"id":"github","displayName":"GitHub","startUrl":"/api/v1/auth/oauth/github/start","qrStartUrl":"/api/v1/auth/oauth/qr/start?provider=github"}]}"#.into(),
        ),
        _ => (404, r#"{"error":{"code":"NOT_FOUND","message":"nope"}}"#.into()),
    })
    .await;
    let api = api(&url);
    api.health().await.unwrap();
    let providers = api.oauth_providers().await.unwrap();
    assert_eq!(providers.len(), 1);
    assert_eq!(providers[0].id, "github");
    assert!(providers[0].supports_qr_login());
}

#[tokio::test]
async fn password_login_and_register() {
    let url = serve(|method, path, auth| match (method, path) {
        ("POST", "/api/v1/auth/login") => (
            200,
            r#"{"token":"web-token-1234567890","account":"alice@example.com","expiresAt":1893456000000}"#.into(),
        ),
        ("POST", "/api/v1/devices/register") => {
            assert_eq!(auth.as_deref(), Some("Bearer web-token-1234567890"));
            (
                200,
                r#"{"accessToken":"acc-1","accessTokenExpiresAt":1893456000000,"refreshToken":"ref-1","refreshTokenExpiresAt":1893456000000}"#.into(),
            )
        }
        ("POST", "/api/v1/auth/refresh") => (
            200,
            r#"{"accessToken":"acc-2","accessTokenExpiresAt":1893456000000,"refreshToken":"ref-2","refreshTokenExpiresAt":1893456000000}"#.into(),
        ),
        _ => (404, r#"{"error":{"code":"NOT_FOUND","message":"nope"}}"#.into()),
    })
    .await;
    let api = api(&url);
    let login = api.login_with_password("alice@example.com", "secret").await.unwrap();
    assert_eq!(login.account, "alice@example.com");
    let device = DeviceDescriptor {
        device_id: "0190a8f0-0000-7000-8000-000000000001".into(),
        name: "Phone".into(),
        role: "client".into(),
        platform: "android".into(),
        identity_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
        client_version: "0.1.0".into(),
    };
    let pair = api.register_device(&device, &login.token).await.unwrap();
    assert_eq!(pair.access_token, "acc-1");
    let refreshed = api.refresh(&device.device_id, "ref-1").await.unwrap();
    assert_eq!(refreshed.access_token, "acc-2");
}

#[tokio::test]
async fn error_envelope_maps_codes() {
    let url = serve(|_, _, _| {
        (
            401,
            r#"{"error":{"code":"AUTH_INVALID","message":"bad token","retryable":false}}"#.into(),
        )
    })
    .await;
    let api = api(&url);
    let err = api
        .account_me("bad")
        .await
        .unwrap_err();
    assert_eq!(err.code, "AUTH_INVALID");
    assert_eq!(err.status, Some(401));
    assert!(err.is_auth_failure());
}

#[tokio::test]
async fn list_hosts_filters_non_hosts() {
    let url = serve(|method, path, _| match (method, path) {
        ("GET", "/api/v1/devices") => (
            200,
            r#"{"items":[
                {"role":"host","deviceId":"h1","name":"PC","platform":"linux","membershipId":"m1","online":true},
                {"role":"client","deviceId":"c1","name":"Phone","platform":"android","membershipId":"m2"}
            ]}"#
                .into(),
        ),
        ("GET", "/api/v1/devices/h1") => (
            200,
            r#"{"role":"host","deviceId":"h1","name":"PC","platform":"linux","identityKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","membershipId":"m1","online":true,"harnessVersion":"0.2.3"}"#.into(),
        ),
        _ => (404, r#"{"error":{"code":"NOT_FOUND","message":"nope"}}"#.into()),
    })
    .await;
    let api = api(&url);
    let hosts = api.list_hosts("token").await.unwrap();
    assert_eq!(hosts.len(), 1);
    assert_eq!(hosts[0].device_id, "h1");
    assert!(hosts[0].online);
}
