//! Device pairing v1, the phone side: scan the computer's QR code, confirm
//! the computer on the phone, show the 8-digit code that the person types
//! into the computer's Remote plugin, then receive this phone's own device
//! credentials.
//!
//! Wire: upstream `docs/device-pairing-v1.md` and
//! `docs/dsh-go-pairing-integration.md` (plugin 0.6.4 line). Proof vectors:
//! `fixtures/pairing/v1/proof.json`.
//!
//! Ported from `packages/dsh_remote`'s `pairing/device_pairing.dart`.

use crate::crypto::{base64url_encode, from_base64url, x25519};
use crate::protocol::decode_wire_json;
use crate::server_api::{normalize_server_url, DeviceTokenPair};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::fmt;
use url::Url;

/// `capabilities.devicePairing` of `GET /api/v1/auth/oauth/providers`.
pub const DEVICE_PAIRING_PROTOCOL: &str = "dsh-pairing-v1";
/// `capabilities.devicePairingQr`: `https://<server>/pair#v1.<ticket>`.
pub const DEVICE_PAIRING_QR_FORMAT: &str = "fragment-ticket-v1";

/// Scanned text past this is refused before parsing (the short code is
/// about 80 bytes; the legacy JSON code well under 1 KiB).
pub const MAX_PAIRING_SCAN_BYTES: usize = 4096;

/// A pairing step the Server or the phone refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingException {
    pub code: String,
    pub message: String,
    /// For `PAIRING_SERVER_MISMATCH`: the Server the code belongs to.
    pub origin: Option<Box<Url>>,
}

impl PairingException {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        PairingException {
            code: code.into(),
            message: message.into(),
            origin: None,
        }
    }
}

impl fmt::Display for PairingException {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PairingException({}): {}", self.code, self.message)
    }
}

impl std::error::Error for PairingException {}

/// What a scanned code says, before anything is sent anywhere.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum PairingScan {
    /// The short code: only a 256-bit ticket; the session comes from
    /// `POST /api/v1/device-pairing/resolve`.
    Ticket { origin: Url, ticket: String },
    /// The legacy JSON code, which carries the whole session (older plugins
    /// and Servers without `devicePairingQr`).
    Legacy { origin: Url, offer: PairingOffer },
}

impl PairingScan {
    pub fn origin(&self) -> &Url {
        match self {
            PairingScan::Ticket { origin, .. } => origin,
            PairingScan::Legacy { origin, .. } => origin,
        }
    }
}

/// Parses scanned text strictly; anything else is `PAIRING_SCAN_INVALID`.
/// The text is never opened as a page and redirects are never followed.
pub fn parse_pairing_scan(text: &str, now_ms: i64) -> Result<PairingScan, PairingException> {
    if text.len() > MAX_PAIRING_SCAN_BYTES {
        return Err(PairingException::new(
            "PAIRING_SCAN_INVALID",
            "The scanned code is too long.",
        ));
    }
    let value = text.trim();
    if value.starts_with('{') {
        return parse_legacy_scan(value, now_ms);
    }
    let Ok(uri) = Url::parse(value) else {
        return Err(PairingException::new(
            "PAIRING_SCAN_INVALID",
            "This is not a DSH Go pairing code.",
        ));
    };
    let fragment = uri.fragment().unwrap_or("");
    let Some(ticket) = fragment.strip_prefix("v1.").filter(|t| is_key32(t)) else {
        return Err(PairingException::new(
            "PAIRING_SCAN_INVALID",
            "This is not a DSH Go pairing code.",
        ));
    };
    if !(uri.scheme() == "https" || uri.scheme() == "http")
        || uri.host_str().is_none_or(str::is_empty)
        || !uri.username().is_empty()
        || uri.path() != "/pair"
        || uri.query().is_some()
    {
        return Err(PairingException::new(
            "PAIRING_SCAN_INVALID",
            "This is not a DSH Go pairing code.",
        ));
    }
    let origin = origin_of(&uri.origin().ascii_serialization())?;
    Ok(PairingScan::Ticket {
        origin,
        ticket: ticket.to_string(),
    })
}

fn parse_legacy_scan(text: &str, now_ms: i64) -> Result<PairingScan, PairingException> {
    let Ok(decoded) = decode_wire_json(text) else {
        return Err(PairingException::new(
            "PAIRING_SCAN_INVALID",
            "This is not a DSH Go pairing code.",
        ));
    };
    let Some(map) = decoded.as_object() else {
        return Err(PairingException::new(
            "PAIRING_SCAN_INVALID",
            "This is not a DSH Go pairing code.",
        ));
    };
    if map.get("type").and_then(Value::as_str) != Some("dsh.remote.pairing") {
        return Err(PairingException::new(
            "PAIRING_SCAN_INVALID",
            "This is not a DSH Go pairing code.",
        ));
    }
    let Some(server) = map.get("serverUrl").and_then(Value::as_str) else {
        return Err(PairingException::new(
            "PAIRING_SCAN_INVALID",
            "This is not a DSH Go pairing code.",
        ));
    };
    let origin = origin_of(server)?;
    if origin.to_string() != server {
        return Err(PairingException::new(
            "PAIRING_SCAN_INVALID",
            "The pairing code names an invalid Server.",
        ));
    }
    let offer = PairingOffer::parse(&Value::Object(map.clone()), &origin, None, now_ms)?;
    Ok(PairingScan::Legacy { origin, offer })
}

fn origin_of(value: &str) -> Result<Url, PairingException> {
    normalize_server_url(value).map_err(|_| {
        PairingException::new(
            "PAIRING_SCAN_INVALID",
            "The pairing code names an insecure or invalid Server.",
        )
    })
}

/// 32 bytes as canonical unpadded base64url (keys, the ticket).
fn is_key32(value: &str) -> bool {
    value.len() == 43
        && matches!(
            value.as_bytes()[42],
            b'A' | b'E' | b'I' | b'M' | b'Q' | b'U' | b'Y' | b'c' | b'g' | b'k' | b'o' | b's' | b'w' | b'0' | b'4' | b'8'
        )
        && value
            .bytes()
            .all(|b| matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'))
        && from_base64url(value)
            .is_ok_and(|bytes| bytes.len() == 32 && base64url_encode(&bytes) == value)
}

/// A wire timestamp, or `None` outside what [`DateTime`] can hold.
fn date(millis: Option<i64>) -> Option<i64> {
    millis.filter(|m| (-8_640_000_000_000_000..=8_640_000_000_000_000).contains(m))
}

/// A device as pairing describes it (the registration descriptor).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingDevice {
    pub device_id: String,
    /// Untrusted display name (escape / truncate in UI).
    pub name: String,
    pub role: String,
    pub platform: String,
    pub identity_key: String,
}

impl PairingDevice {
    /// `lowercaseHex(SHA256(key))`, the full fingerprint both sides show.
    pub fn fingerprint(&self) -> String {
        pairing_fingerprint(&self.identity_key)
    }

    pub fn from_json(json: &Value) -> Option<Self> {
        let map = json.as_object()?;
        let id = map.get("deviceId").and_then(Value::as_str)?;
        let name = map.get("name").and_then(Value::as_str)?;
        let role = map.get("role").and_then(Value::as_str)?;
        let platform = map.get("platform").and_then(Value::as_str)?;
        let key = map.get("identityKey").and_then(Value::as_str)?;
        if id.is_empty()
            || id.len() > 128
            || name.len() > 256
            || !(role == "host" || role == "client")
            || platform.len() > 64
            || !is_key32(key)
        {
            return None;
        }
        Some(PairingDevice {
            device_id: id.to_string(),
            name: name.to_string(),
            role: role.to_string(),
            platform: platform.to_string(),
            identity_key: key.to_string(),
        })
    }

    pub fn to_json(&self) -> Map<String, Value> {
        let mut map = Map::new();
        map.insert("deviceId".into(), Value::String(self.device_id.clone()));
        map.insert("name".into(), Value::String(self.name.clone()));
        map.insert("role".into(), Value::String(self.role.clone()));
        map.insert("platform".into(), Value::String(self.platform.clone()));
        map.insert("identityKey".into(), Value::String(self.identity_key.clone()));
        map
    }

    pub fn same_identity(&self, other: &PairingDevice) -> bool {
        self.device_id == other.device_id
            && self.identity_key == other.identity_key
            && self.role == other.role
    }
}

/// `lowercaseHex(SHA256(decodedIdentityKey))`, grouped for reading by
/// `format_pairing_fingerprint`; never a prefix of the raw key.
pub fn pairing_fingerprint(identity_key: &str) -> String {
    let raw = from_base64url(identity_key).unwrap_or_default();
    Sha256::digest(&raw)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// `1a2b 3c4d ...` (16 groups of 4).
pub fn format_pairing_fingerprint(fingerprint: &str) -> String {
    fingerprint
        .as_bytes()
        .chunks(4)
        .map(|chunk| std::str::from_utf8(chunk).unwrap_or(""))
        .collect::<Vec<_>>()
        .join(" ")
}

/// A resolved pairing session, pinned for its whole life: later status and
/// completion must name the same session, Host and Server key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingOffer {
    pub origin: Url,
    pub session_id: String,
    pub expires_at_ms: i64,
    pub server_public_key: String,
    /// Secret: never log it.
    pub scan_secret: String,
    pub host: PairingDevice,
}

impl PairingOffer {
    /// Tolerated clock difference between the phone and the Server.
    pub const CLOCK_SKEW_MS: i64 = 120_000;

    /// Validates a resolve response (or the legacy QR body) against `origin`
    /// and, for the short code, its `ticket`.
    pub fn parse(
        json: &Value,
        origin: &Url,
        ticket: Option<&str>,
        now_ms: i64,
    ) -> Result<Self, PairingException> {
        let Some(map) = json.as_object() else {
            return Err(PairingException::new(
                "PAIRING_SCAN_INVALID",
                "The Server returned an invalid pairing session.",
            ));
        };
        let session_id = map.get("sessionId").and_then(Value::as_str);
        let expires_at = map.get("expiresAt").and_then(Value::as_i64);
        let server_key = map.get("serverPublicKey").and_then(Value::as_str);
        let scan_secret = map.get("scanSecret").and_then(Value::as_str);
        let host = map.get("host").and_then(PairingDevice::from_json);
        if map.get("v").and_then(Value::as_i64) != Some(1)
            || !matches!(session_id, Some(id) if is_uuid(id))
            || date(expires_at).is_none()
            || !matches!(server_key, Some(k) if is_key32(k))
            || !matches!(scan_secret, Some(s) if is_key32(s))
            || ticket.is_some_and(|t| scan_secret != Some(t))
            || !matches!(&host, Some(h) if h.role == "host")
            || host.as_ref().is_some_and(|h| h.identity_key == server_key.unwrap_or(""))
        {
            return Err(PairingException::new(
                "PAIRING_SCAN_INVALID",
                "The Server returned an invalid pairing session.",
            ));
        }
        let expires = date(expires_at).unwrap();
        // Sessions live 180 s; a far-future deadline is not one.
        if expires < now_ms - Self::CLOCK_SKEW_MS || expires > now_ms + 600_000 {
            return Err(PairingException::new(
                "PAIRING_EXPIRED",
                "This pairing code expired. Show a new code on the computer.",
            ));
        }
        Ok(PairingOffer {
            origin: origin.clone(),
            session_id: session_id.unwrap().to_string(),
            expires_at_ms: expires,
            server_public_key: server_key.unwrap().to_string(),
            scan_secret: scan_secret.unwrap().to_string(),
            host: host.unwrap(),
        })
    }

    pub fn path(&self, operation: &str) -> String {
        format!("/api/v1/device-pairing/sessions/{}/{}", self.session_id, operation)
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

/// `X-DSH-Pairing-Proof` for one pairing POST, unpadded base64url of
///
/// ```text
/// HMAC-SHA256(
///   HKDF-SHA256(X25519(device, server), salt=sessionId, info="dsh-pairing-v1/<side>"),
///   "POST\n<path>\n<hex(SHA256(rawJson))>")
/// ```
///
/// `raw_json` must be the exact text sent.
pub fn pairing_proof(
    device_private_key: &[u8],
    server_public_key: &str,
    session_id: &str,
    side: &str,
    path: &str,
    raw_json: &str,
) -> Result<String, PairingException> {
    let key = pairing_proof_key(device_private_key, server_public_key, session_id, side)?;
    let body_hash = Sha256::digest(raw_json.as_bytes());
    let body_hash_hex: String = body_hash.iter().map(|b| format!("{b:02x}")).collect();
    let mac = hmac_sha256(&key, format!("POST\n{path}\n{body_hash_hex}").as_bytes());
    Ok(base64url_encode(&mac))
}

/// The HKDF output behind [`pairing_proof`] (exposed for the fixed vectors).
pub fn pairing_proof_key(
    device_private_key: &[u8],
    server_public_key: &str,
    session_id: &str,
    side: &str,
) -> Result<Vec<u8>, PairingException> {
    if side != "mobile" && side != "host" {
        return Err(PairingException::new("INVALID_ARGUMENT", "side must be mobile or host"));
    }
    let server_key = from_base64url(server_public_key).map_err(|_| {
        PairingException::new("INVALID_ARGUMENT", "serverPublicKey is not base64url")
    })?;
    let shared = x25519(device_private_key, &server_key, false).map_err(|e| {
        PairingException::new("INVALID_ARGUMENT", e.message)
    })?;
    Ok(hkdf_sha256(
        &shared,
        session_id.as_bytes(),
        format!("dsh-pairing-v1/{side}").as_bytes(),
        32,
    ))
}

/// RFC 5869 HKDF-SHA256.
pub fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8], length: usize) -> Vec<u8> {
    assert!((1..=255 * 32).contains(&length), "HKDF length out of range");
    let prk = hmac_sha256(if salt.is_empty() { &[0u8; 32] } else { salt }, ikm);
    let mut out = Vec::with_capacity(length);
    let mut previous: Vec<u8> = Vec::new();
    let mut counter = 1u8;
    while out.len() < length {
        let mut input = previous.clone();
        input.extend_from_slice(info);
        input.push(counter);
        previous = hmac_sha256(&prk, &input);
        out.extend_from_slice(&previous);
        counter += 1;
    }
    out.truncate(length);
    out
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    use hmac::{Hmac, Mac};
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

/// `POST .../claim` → the code to type into the computer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingClaim {
    /// Exactly 8 ASCII digits, leading zeros kept. Show it only on the
    /// pairing screen: never log, notify, copy or share it.
    pub verification_code: String,
    pub expires_at_ms: i64,
}

impl PairingClaim {
    pub fn parse(json: &Value) -> Result<Self, PairingException> {
        let Some(map) = json.as_object() else {
            return Err(PairingException::new(
                "PAIRING_FAILED",
                "The Server returned an invalid pairing claim.",
            ));
        };
        let code = map.get("verificationCode").and_then(Value::as_str);
        let expires = date(map.get("expiresAt").and_then(Value::as_i64));
        if map.get("state").and_then(Value::as_str) != Some("claimed")
            || !matches!(code, Some(c) if c.len() == 8 && c.bytes().all(|b| b.is_ascii_digit()))
            || expires.is_none()
        {
            return Err(PairingException::new(
                "PAIRING_FAILED",
                "The Server returned an invalid pairing claim.",
            ));
        }
        Ok(PairingClaim {
            verification_code: code.unwrap().to_string(),
            expires_at_ms: expires.unwrap(),
        })
    }
}

/// Session states (`created → claimed → approved → completed`, or a
/// terminal failure).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingState {
    Created,
    Claimed,
    /// The computer submitted the right code; the Server is still finishing
    /// the binding. No access yet.
    Approved,
    Completed,
    Failed,
    Cancelled,
    Expired,
}

impl PairingState {
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            PairingState::Completed
                | PairingState::Failed
                | PairingState::Cancelled
                | PairingState::Expired
        )
    }

    pub fn from_wire(value: &str) -> Option<Self> {
        match value {
            "created" => Some(PairingState::Created),
            "claimed" => Some(PairingState::Claimed),
            "approved" => Some(PairingState::Approved),
            "completed" => Some(PairingState::Completed),
            "failed" => Some(PairingState::Failed),
            "cancelled" => Some(PairingState::Cancelled),
            "expired" => Some(PairingState::Expired),
            _ => None,
        }
    }
}

/// This phone's credentials from a completed session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingCredentials {
    /// `dsh-device:<UUID>` for a device-only account, else the existing account.
    pub account: String,
    /// `device_only` or `standard`.
    pub account_kind: String,
    pub device: PairingDevice,
    pub tokens: DeviceTokenPair,
    pub pairing_restricted: bool,
}

/// One `mobile/status` answer, checked against the pinned session and this
/// phone's identity: any mismatch fails closed (`PAIRING_IDENTITY_MISMATCH`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingStatus {
    pub state: PairingState,
    pub recover_until_ms: Option<i64>,
    /// `verification_failed` (the computer typed a wrong code) or a stable
    /// Server error code (`PAIRING_ACCOUNT_CONFLICT`, ...).
    pub failure_reason: Option<String>,
    /// Only for [`PairingState::Completed`].
    pub credentials: Option<PairingCredentials>,
}

impl PairingStatus {
    pub fn parse(
        json: &Value,
        offer: &PairingOffer,
        mobile: &PairingDevice,
        now_ms: i64,
    ) -> Result<Self, PairingException> {
        let Some(map) = json.as_object() else {
            return Err(PairingException::new(
                "PAIRING_FAILED",
                "The Server returned an invalid pairing status.",
            ));
        };
        let state = map
            .get("state")
            .and_then(Value::as_str)
            .and_then(PairingState::from_wire);
        let host = map.get("host").and_then(PairingDevice::from_json);
        let phone = map.get("mobile").and_then(PairingDevice::from_json);
        if map.get("v").and_then(Value::as_i64) != Some(1) || state.is_none() {
            return Err(PairingException::new(
                "PAIRING_FAILED",
                "The Server returned an invalid pairing status.",
            ));
        }
        if map.get("sessionId").and_then(Value::as_str) != Some(offer.session_id.as_str())
            || !matches!(&host, Some(h) if h.same_identity(&offer.host))
            || !matches!(&phone, Some(p) if p.same_identity(mobile))
        {
            return Err(PairingException::new(
                "PAIRING_IDENTITY_MISMATCH",
                "The pairing session no longer matches this computer or this phone.",
            ));
        }
        let recover = date(map.get("recoverUntil").and_then(Value::as_i64));
        let reason = map
            .get("failureReason")
            .and_then(Value::as_str)
            .filter(|r| !r.is_empty() && r.len() <= 128)
            .map(str::to_string);
        let credentials = if state == Some(PairingState::Completed) {
            Some(parse_credentials(
                map.get("credentials").cloned().unwrap_or(Value::Null),
                mobile,
                now_ms,
            )?)
        } else {
            None
        };
        Ok(PairingStatus {
            state: state.unwrap(),
            recover_until_ms: recover,
            failure_reason: reason,
            credentials,
        })
    }
}

fn parse_credentials(
    json: Value,
    mobile: &PairingDevice,
    now_ms: i64,
) -> Result<PairingCredentials, PairingException> {
    let Some(map) = json.as_object() else {
        return Err(PairingException::new(
            "PAIRING_IDENTITY_MISMATCH",
            "The Server returned invalid device credentials.",
        ));
    };
    let account = map.get("account").and_then(Value::as_str);
    let kind = map.get("accountKind").and_then(Value::as_str);
    let device = map.get("device").and_then(PairingDevice::from_json);
    let restricted = map.get("pairingRestricted").and_then(Value::as_bool);
    let tokens = map
        .get("tokens")
        .and_then(|t| t.as_object())
        .and_then(|t| DeviceTokenPair::parse(t).ok());
    if !matches!(account, Some(a) if !a.is_empty() && a.len() <= 320)
        || !matches!(kind, Some("device_only") | Some("standard"))
        || !matches!(&device, Some(d) if d.same_identity(mobile) && d.role == "client")
        || map.get("inboundOnly") != Some(&Value::Bool(false))
        || restricted.is_none()
        || !matches!(&tokens, Some(t) if t.access_token_expires_at_ms > now_ms && t.refresh_token_expires_at_ms > now_ms)
    {
        return Err(PairingException::new(
            "PAIRING_IDENTITY_MISMATCH",
            "The Server returned invalid device credentials.",
        ));
    }
    Ok(PairingCredentials {
        account: account.unwrap().to_string(),
        account_kind: kind.unwrap().to_string(),
        device: device.unwrap(),
        tokens: tokens.unwrap(),
        pairing_restricted: restricted.unwrap(),
    })
}

/// The exact claim body, serialized once (its bytes are what the proof signs).
pub fn pairing_claim_body(
    scan_secret: &str,
    device: &PairingDevice,
    deepseek_user_id: Option<&str>,
) -> Result<String, PairingException> {
    if let Some(id) = deepseek_user_id {
        if id.is_empty() || id.len() > 256 {
            return Err(PairingException::new(
                "INVALID_ARGUMENT",
                "deepseekUserId must be 1–256 characters",
            ));
        }
    }
    let mut body = Map::new();
    body.insert("scanSecret".into(), Value::String(scan_secret.into()));
    body.insert("device".into(), Value::Object(device.to_json()));
    if let Some(id) = deepseek_user_id {
        body.insert("deepseekUserId".into(), Value::String(id.into()));
    }
    Ok(serde_json::to_string(&Value::Object(body)).unwrap())
}
