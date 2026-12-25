//! RTCH chunking round-trip and selected-path classification.

use dsh_remote::peer_connection::{
    selected_peer_network_info, selected_peer_path, selected_peer_round_trip_time,
};
use dsh_remote::rtc_chunking::{RtcChunkCodec, RTC_CHUNK_MAX_MESSAGE_BYTES};
use dsh_remote::transport::RemoteTransportMode;
use serde_json::{json, Map, Value};

#[test]
fn small_message_passes_through() {
    let mut codec = RtcChunkCodec::new();
    let frames = codec.encode(b"hello").unwrap();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0], b"hello");
    assert_eq!(codec.decode(b"hello").unwrap().unwrap(), b"hello");
}

#[test]
fn large_message_round_trip() {
    let data: Vec<u8> = (0..20_000u32).map(|i| (i % 251) as u8).collect();
    let mut encoder = RtcChunkCodec::new();
    let frames = encoder.encode(&data).unwrap();
    assert_eq!(frames.len(), 3);
    let mut decoder = RtcChunkCodec::new();
    let mut assembled = None;
    for frame in &frames {
        if let Some(message) = decoder.decode(frame).unwrap() {
            assembled = Some(message);
        }
    }
    assert_eq!(assembled.unwrap(), data);
}

#[test]
fn oversize_rejected() {
    let mut codec = RtcChunkCodec::new();
    let data = vec![0u8; RTC_CHUNK_MAX_MESSAGE_BYTES + 1];
    assert!(codec.encode(&data).is_err());
}

#[test]
fn out_of_order_rejected() {
    let mut encoder = RtcChunkCodec::new();
    let data = vec![7u8; 20_000];
    let frames = encoder.encode(&data).unwrap();
    let mut decoder = RtcChunkCodec::new();
    assert!(decoder.decode(&frames[0]).unwrap().is_none());
    assert!(decoder.decode(&frames[2]).is_err());
}

fn stats_pair(local_type: &str, remote_type: &str, local_addr: &str, remote_addr: &str) -> Vec<Map<String, Value>> {
    vec![
        json!({"id": "pair-1", "type": "candidate-pair", "selected": true, "state": "succeeded",
               "localCandidateId": "local-1", "remoteCandidateId": "remote-1",
               "currentRoundTripTime": 0.042}).as_object().unwrap().clone(),
        json!({"id": "local-1", "type": "local-candidate", "candidateType": local_type,
               "address": local_addr, "protocol": "udp"}).as_object().unwrap().clone(),
        json!({"id": "remote-1", "type": "remote-candidate", "candidateType": remote_type,
               "address": remote_addr, "protocol": "udp"}).as_object().unwrap().clone(),
    ]
}

#[test]
fn lan_pair_classification() {
    let stats = stats_pair("host", "host", "192.168.1.2", "192.168.1.3");
    assert_eq!(selected_peer_path(&stats), Some(RemoteTransportMode::Lan));
    assert_eq!(
        selected_peer_round_trip_time(&stats),
        Some(std::time::Duration::from_millis(42))
    );
    let info = selected_peer_network_info(&stats).unwrap();
    assert_eq!(info.local_ip_version, Some(dsh_remote::transport::RemoteIpVersion::Ipv4));
    assert_eq!(info.protocol, Some(dsh_remote::transport::RemoteIceProtocol::Udp));
}

#[test]
fn relay_pair_is_turn() {
    let stats = stats_pair("relay", "relay", "203.0.113.1", "203.0.113.2");
    assert_eq!(selected_peer_path(&stats), Some(RemoteTransportMode::Turn));
}

#[test]
fn public_pair_is_p2p() {
    let stats = stats_pair("srflx", "srflx", "203.0.113.1", "198.51.100.2");
    assert_eq!(selected_peer_path(&stats), Some(RemoteTransportMode::P2p));
}
