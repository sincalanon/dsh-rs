//! What the WebRTC transport needs from a platform WebRTC stack, plus the
//! selected-path classification of upstream `packages/webrtc/src/
//! rtc-data-channel.ts` (`inspectSelectedPath`) and `rtc-adapter.ts`.
//! Ported from `packages/dsh_remote`'s `transport/peer_connection.dart`.

use crate::transport::{RemoteIpVersion, RemotePeerNetworkInfo, RemoteTransportMode};
use serde_json::{Map, Value};
use std::time::Duration;

/// DataChannel label of protocol v1 (`ordered: true`).
pub const REMOTE_DATA_CHANNEL_LABEL: &str = "dsh";

/// One ICE server as `GET /api/v1/turn/credentials` returns it. TURN
/// credentials are short-lived and bound to one connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteIceServer {
    pub urls: Vec<String>,
    pub username: Option<String>,
    pub credential: Option<String>,
}

impl RemoteIceServer {
    /// The `iceServers` entry of an `RTCConfiguration`.
    pub fn to_json(&self) -> Map<String, Value> {
        let mut map = Map::new();
        map.insert(
            "urls".into(),
            Value::Array(self.urls.iter().map(|u| Value::String(u.clone())).collect()),
        );
        if let Some(username) = &self.username {
            map.insert("username".into(), Value::String(username.clone()));
        }
        if let Some(credential) = &self.credential {
            map.insert("credential".into(), Value::String(credential.clone()));
        }
        map
    }
}

/// `servers` without TURN: direct candidates (host, server reflexive) only.
pub fn stun_only_ice_servers(servers: &[RemoteIceServer]) -> Vec<RemoteIceServer> {
    servers
        .iter()
        .filter_map(|server| {
            let urls: Vec<String> = server
                .urls
                .iter()
                .filter(|u| is_stun_url(u))
                .cloned()
                .collect();
            (!urls.is_empty()).then_some(RemoteIceServer {
                urls,
                username: None,
                credential: None,
            })
        })
        .collect()
}

fn is_stun_url(url: &str) -> bool {
    let value = url.trim().to_ascii_lowercase();
    value.starts_with("stun:") || value.starts_with("stuns:")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteIceTransportPolicy {
    All,
    Relay,
}

/// One WebRTC peer connection with a single ordered DataChannel, as the
/// offering side. The app implements it over `webrtc-rs`; the package
/// itself stays free of a concrete stack.
#[async_trait::async_trait]
pub trait RemotePeerConnection: Send + Sync {
    /// Creates the ordered DataChannel `channel_label` and an offer, sets
    /// the offer as the local description and returns its SDP. Local
    /// candidates then trickle through `on_ice_candidate`.
    async fn create_offer(&self, channel_label: &str) -> Result<String, String>;
    /// Sets the Host's answer as the remote description.
    async fn set_answer(&self, sdp: &str) -> Result<(), String>;
    /// Adds one of the Host's ICE candidates (after `set_answer`).
    async fn add_ice_candidate(&self, candidate: Map<String, Value>) -> Result<(), String>;
    /// Sends one binary DataChannel message; messages keep their order.
    async fn send(&self, data: &[u8]) -> Result<(), String>;
    /// `getStats()` reports, each a map with its `type`, `id` and values.
    async fn stats(&self) -> Result<Vec<Map<String, Value>>, String>;
    /// Releases the connection. No handler fires afterwards.
    async fn close(&self);
}

/// The data plane of the selected candidate pair in `stats`: `turn` when
/// either side is a relay candidate, `lan` for a pair on the local network,
/// else `p2p`; `None` while no pair is selected.
pub fn selected_peer_path(stats: &[Map<String, Value>]) -> Option<RemoteTransportMode> {
    let pair = selected_peer_pair(stats)?;
    let candidates = index_candidates(stats);
    let local = candidates.get(pair.get("localCandidateId")?.as_str()?).copied();
    let remote = candidates.get(pair.get("remoteCandidateId")?.as_str()?).copied();
    if local.is_none() && remote.is_none() {
        return None;
    }
    let local_type = local.and_then(|c| c.get("candidateType")).and_then(Value::as_str);
    let remote_type = remote.and_then(|c| c.get("candidateType")).and_then(Value::as_str);
    if local_type == Some("relay") || remote_type == Some("relay") {
        return Some(RemoteTransportMode::Turn);
    }
    let lan = is_lan_pair(local_type, remote_type, scope(local), scope(remote));
    Some(if lan {
        RemoteTransportMode::Lan
    } else {
        RemoteTransportMode::P2p
    })
}

/// RTT from the selected candidate pair only, in the WebRTC stats unit
/// (seconds). Ambiguous or stale selected pairs remain unknown.
pub fn selected_peer_round_trip_time(stats: &[Map<String, Value>]) -> Option<Duration> {
    let rtt = selected_peer_pair(stats)?.get("currentRoundTripTime")?.as_f64()?;
    if (0.0..=3600.0).contains(&rtt) {
        Some(Duration::from_secs_f64(rtt))
    } else {
        None
    }
}

/// IP versions and ICE protocol of the current selected pair. An mDNS name,
/// missing address or unknown protocol stays unknown; addresses are discarded.
pub fn selected_peer_network_info(stats: &[Map<String, Value>]) -> Option<RemotePeerNetworkInfo> {
    let pair = selected_peer_pair(stats)?;
    let candidates = index_candidates(stats);
    let local = candidates.get(pair.get("localCandidateId")?.as_str()?).copied();
    let remote = candidates.get(pair.get("remoteCandidateId")?.as_str()?).copied();
    if local.is_none() && remote.is_none() {
        return None;
    }
    let local_protocol = ice_protocol(local.and_then(|c| c.get("protocol")));
    let remote_protocol = ice_protocol(remote.and_then(|c| c.get("protocol")));
    Some(RemotePeerNetworkInfo {
        local_ip_version: ip_version(local),
        remote_ip_version: ip_version(remote),
        protocol: if local_protocol.is_some() && remote_protocol.is_some() && local_protocol != remote_protocol {
            None
        } else {
            local_protocol.or(remote_protocol)
        },
    })
}

fn index_candidates(stats: &[Map<String, Value>]) -> std::collections::HashMap<&str, &Map<String, Value>> {
    stats
        .iter()
        .filter(|e| matches!(e.get("type").and_then(Value::as_str), Some("local-candidate") | Some("remote-candidate")))
        .filter_map(|e| e.get("id").and_then(Value::as_str).map(|id| (id, e)))
        .collect()
}

fn selected_peer_pair(stats: &[Map<String, Value>]) -> Option<&Map<String, Value>> {
    let pairs: std::collections::HashMap<&str, &Map<String, Value>> = stats
        .iter()
        .filter(|e| e.get("type").and_then(Value::as_str) == Some("candidate-pair"))
        .filter_map(|e| e.get("id").and_then(Value::as_str).map(|id| (id, e)))
        .collect();
    let ids: Vec<&str> = stats
        .iter()
        .filter(|e| e.get("type").and_then(Value::as_str) == Some("transport"))
        .filter_map(|e| e.get("selectedCandidatePairId").and_then(Value::as_str))
        .collect();
    if !ids.is_empty() {
        // A missing current pair must not be replaced by an old nominated one.
        if ids.len() != 1 {
            return None;
        }
        let pair = pairs.get(ids[0])?;
        return (pair.get("state").and_then(Value::as_str) != Some("failed")).then_some(*pair);
    }
    let selected: Vec<&&Map<String, Value>> = pairs
        .values()
        .filter(|e| e.get("selected") == Some(&Value::Bool(true)) && e.get("state").and_then(Value::as_str) != Some("failed"))
        .collect();
    if !selected.is_empty() {
        return (selected.len() == 1).then_some(*selected[0]);
    }
    // Some native stacks omit transport stats. Only an unambiguous successful
    // nomination can stand in; old and new nominated pairs may coexist.
    let nominated: Vec<&&Map<String, Value>> = pairs
        .values()
        .filter(|e| e.get("nominated") == Some(&Value::Bool(true)) && e.get("state").and_then(Value::as_str) == Some("succeeded"))
        .collect();
    (nominated.len() == 1).then_some(*nominated[0])
}

fn ip_version(candidate: Option<&Map<String, Value>>) -> Option<RemoteIpVersion> {
    let address = candidate?
        .get("address")
        .and_then(Value::as_str)
        .or_else(|| candidate.and_then(|c| c.get("ip")).and_then(Value::as_str))?;
    match address.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(_)) => Some(RemoteIpVersion::Ipv4),
        Ok(std::net::IpAddr::V6(_)) => Some(RemoteIpVersion::Ipv6),
        Err(_) => None,
    }
}

fn ice_protocol(value: Option<&Value>) -> Option<crate::transport::RemoteIceProtocol> {
    match value.and_then(Value::as_str) {
        Some("udp" | "UDP") => Some(crate::transport::RemoteIceProtocol::Udp),
        Some("tcp" | "TCP") => Some(crate::transport::RemoteIceProtocol::Tcp),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scope {
    Loopback,
    LinkLocal,
    Private,
    Cgnat,
    Reserved,
    Public,
    Unknown,
}

fn scope(candidate: Option<&Map<String, Value>>) -> Scope {
    let Some(address) = candidate
        .and_then(|c| c.get("address").and_then(Value::as_str))
        .or_else(|| candidate.and_then(|c| c.get("ip")).and_then(Value::as_str))
    else {
        return Scope::Unknown;
    };
    if address.is_empty() {
        return Scope::Unknown;
    }
    if address.contains(':') {
        let Ok(std::net::IpAddr::V6(bytes)) = address.parse::<std::net::IpAddr>() else {
            return Scope::Unknown;
        };
        let octets = bytes.octets();
        if octets[..15].iter().all(|b| *b == 0) && octets[15] == 1 {
            return Scope::Loopback;
        }
        if octets[0] == 0xfe && (octets[1] & 0xc0) == 0x80 {
            return Scope::LinkLocal;
        }
        // Tailscale's fd7a:115c:a1e0::/48 overlay is not a physical LAN.
        if octets[0] == 0xfd
            && octets[1] == 0x7a
            && octets[2] == 0x11
            && octets[3] == 0x5c
            && octets[4] == 0xa1
            && octets[5] == 0xe0
        {
            return Scope::Cgnat;
        }
        if (octets[0] & 0xfe) == 0xfc {
            return Scope::Private;
        }
        if octets[0] == 0xff || octets.iter().all(|b| *b == 0) {
            return Scope::Reserved;
        }
        return Scope::Public;
    }
    let parts: Vec<Option<u8>> = address
        .split('.')
        .map(|part| part.parse::<u8>().ok())
        .collect();
    if parts.len() != 4 || parts.iter().any(Option::is_none) {
        return Scope::Unknown;
    }
    let [a, b, _, _] = [parts[0], parts[1], parts[2], parts[3]].map(Option::unwrap);
    if a == 0 || a >= 240 {
        return Scope::Reserved;
    }
    if a == 127 {
        return Scope::Loopback;
    }
    if a == 169 && b == 254 {
        return Scope::LinkLocal;
    }
    if a == 100 && (64..=127).contains(&b) {
        return Scope::Cgnat;
    }
    if a >= 224 {
        return Scope::Reserved;
    }
    if a == 10 || (a == 192 && b == 168) || (a == 172 && (16..=31).contains(&b)) {
        return Scope::Private;
    }
    Scope::Public
}

fn is_local(scope: Scope) -> bool {
    matches!(scope, Scope::Private | Scope::LinkLocal | Scope::Loopback)
}

fn is_lan_pair(local_type: Option<&str>, remote_type: Option<&str>, local: Scope, remote: Scope) -> bool {
    fn explicitly_remote(s: Scope) -> bool {
        matches!(s, Scope::Public | Scope::Cgnat | Scope::Reserved)
    }
    if local_type == Some("host") && remote_type == Some("host") {
        return !explicitly_remote(local) && !explicitly_remote(remote);
    }
    const DIRECT: [&str; 2] = ["host", "prflx"];
    if !matches!(local_type, Some(t) if DIRECT.contains(&t))
        || !matches!(remote_type, Some(t) if DIRECT.contains(&t))
    {
        return false;
    }
    if is_local(local) && is_local(remote) {
        return true;
    }
    // libwebrtc reports an mDNS-hidden LAN peer as prflx without an address.
    (local_type == Some("host") && is_local(local) && remote_type == Some("prflx") && remote == Scope::Unknown)
        || (remote_type == Some("host") && is_local(remote) && local_type == Some("prflx") && local == Scope::Unknown)
}
