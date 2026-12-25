//! Pairing proof vectors (fixtures/pairing/proof_v1.json, copied verbatim
//! from ds-harness-remote) plus scan/offer/claim/status parsing.

use dsh_remote::crypto::from_base64url;
use dsh_remote::pairing::*;
use serde_json::json;
use std::fs;

fn fixture() -> serde_json::Value {
    let text = fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/pairing-proof.json"
    ))
    .unwrap();
    serde_json::from_str(&text).unwrap()
}

#[test]
fn proof_vectors_match() {
    let fixture = fixture();
    let session_id = fixture["sessionId"].as_str().unwrap();
    let device_private = from_base64url(fixture["devicePrivateKey"].as_str().unwrap()).unwrap();
    let server_public = fixture["serverPublicKey"].as_str().unwrap();
    for vector in fixture["vectors"].as_array().unwrap() {
        let side = vector["side"].as_str().unwrap();
        let path = vector["path"].as_str().unwrap();
        let body = vector["body"].as_str().unwrap();
        let proof_key = pairing_proof_key(&device_private, server_public, session_id, side).unwrap();
        assert_eq!(
            dsh_remote::crypto::base64url_encode(&proof_key),
            vector["proofKey"].as_str().unwrap(),
            "proofKey {side} {path}"
        );
        let proof = pairing_proof(&device_private, server_public, session_id, side, path, body).unwrap();
        assert_eq!(proof, vector["proof"].as_str().unwrap(), "proof {side} {path}");
    }
}

#[test]
fn scan_parses_ticket_and_rejects_garbage() {
    let ticket = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let scan = parse_pairing_scan(&format!("https://dsh.r2049.cn/pair#v1.{ticket}"), 1_700_000_000_000)
        .unwrap();
    assert!(matches!(scan, PairingScan::Ticket { .. }));
    assert!(parse_pairing_scan("https://dsh.r2049.cn/pair#v1.short", 0).is_err());
    assert!(parse_pairing_scan("not a code", 0).is_err());
    assert!(parse_pairing_scan("https://dsh.r2049.cn/other#v1.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", 0).is_err());
}

#[test]
fn offer_parse_validates_expiry_and_keys() {
    let host = json!({
        "deviceId": "h1", "name": "PC", "role": "host", "platform": "linux",
        "identityKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    });
    let body = json!({
        "v": 1,
        "sessionId": "019a0000-0000-7000-8000-000000000001",
        "expiresAt": 1_700_000_120_000_i64,
        "serverPublicKey": "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA",
        "scanSecret": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "host": host
    });
    let origin = url::Url::parse("https://dsh.r2049.cn").unwrap();
    let offer = PairingOffer::parse(&body, &origin, None, 1_700_000_000_000).unwrap();
    assert_eq!(offer.host.name, "PC");
    // Expired: now past the deadline by more than the clock skew.
    assert!(PairingOffer::parse(&body, &origin, None, 1_700_000_300_000).is_err());
}

#[test]
fn claim_and_status_parse() {
    let claim = PairingClaim::parse(&json!({
        "state": "claimed", "verificationCode": "01234567", "expiresAt": 1_700_000_120_000_i64
    }))
    .unwrap();
    assert_eq!(claim.verification_code, "01234567");
    assert!(PairingClaim::parse(&json!({
        "state": "claimed", "verificationCode": "123", "expiresAt": 1_700_000_120_000_i64
    }))
    .is_err());
}

#[test]
fn fingerprint_is_sha256_hex() {
    let device = PairingDevice {
        device_id: "d1".into(),
        name: "Phone".into(),
        role: "client".into(),
        platform: "android".into(),
        identity_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
    };
    let fingerprint = device.fingerprint();
    assert_eq!(fingerprint.len(), 64);
    assert_eq!(format_pairing_fingerprint(&fingerprint).len(), 79); // 64 hex + 15 spaces
}
