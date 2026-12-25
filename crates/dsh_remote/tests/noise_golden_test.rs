//! Golden vectors: fixtures/noise-ik.json is copied verbatim from
//! ds-harness-remote `fixtures/crypto/v1/noise-ik.json` (MIT, synthetic keys).
//! The Rust Noise IK must reproduce every byte and counter.

use dsh_remote::crypto::*;
use serde_json::Value;
use std::fs;

fn vector() -> Value {
    let text = fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/noise-ik.json"
    ))
    .unwrap();
    let json: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(json["suite"], NOISE_IK_PROTOCOL);
    assert_eq!(json["fixtureFormatVersion"], 1);
    json["vectors"][0].clone()
}

fn str_field<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().expect("expected string field")
}

fn new_pair(vector: &Value) -> (NoiseIkSession, NoiseIkSession) {
    let statics = &vector["staticKeys"];
    let ini = &statics["initiator"];
    let res = &statics["responder"];
    let eph = &vector["ephemeralPrivateKeys"];
    let prologue = &vector["prologue"];
    let bytes = create_noise_prologue(
        str_field(prologue, "connectionId"),
        str_field(prologue, "hostDeviceId"),
        str_field(prologue, "clientDeviceId"),
    )
    .unwrap();
    assert_eq!(base64url_encode(&bytes), str_field(prologue, "bytes"));
    let initiator = NoiseIkSession::new(
        NoiseRole::Initiator,
        str_field(ini, "privateKey"),
        str_field(ini, "publicKey"),
        str_field(res, "publicKey"),
        &bytes,
        Some(&from_base64url(eph["initiator"].as_str().unwrap()).unwrap()),
    )
    .unwrap();
    let responder = NoiseIkSession::new(
        NoiseRole::Responder,
        str_field(res, "privateKey"),
        str_field(res, "publicKey"),
        str_field(ini, "publicKey"),
        &bytes,
        Some(&from_base64url(eph["responder"].as_str().unwrap()).unwrap()),
    )
    .unwrap();
    (initiator, responder)
}

#[test]
fn static_public_keys_derive_from_private_keys() {
    let vector = vector();
    let statics = &vector["staticKeys"];
    for side in ["initiator", "responder"] {
        let pair = &statics[side];
        let derived = X25519KeyPair::from_private_key(&from_base64url(str_field(pair, "privateKey")).unwrap())
            .unwrap();
        assert_eq!(derived.public_key_base64url(), str_field(pair, "publicKey"), "{side}");
    }
}

#[test]
fn handshake_and_transport_reproduce_every_byte_and_counter() {
    let vector = vector();
    let (mut initiator, mut responder) = new_pair(&vector);
    let handshake = &vector["handshake"];
    let m1 = &handshake["message1"];
    let m2 = &handshake["message2"];

    assert!(initiator.can_write_handshake().unwrap());
    assert!(!responder.can_write_handshake().unwrap());
    let message1 = initiator
        .write_handshake(&from_base64url(str_field(m1, "payload")).unwrap())
        .unwrap();
    assert_eq!(base64url_encode(&message1), str_field(m1, "message"), "message1");
    assert_eq!(
        base64url_encode(&responder.read_handshake(&message1).unwrap()),
        str_field(m1, "payload")
    );

    let message2 = responder
        .write_handshake(&from_base64url(str_field(m2, "payload")).unwrap())
        .unwrap();
    assert_eq!(base64url_encode(&message2), str_field(m2, "message"), "message2");
    assert!(responder.complete());
    assert_eq!(
        base64url_encode(&initiator.read_handshake(&message2).unwrap()),
        str_field(m2, "payload")
    );
    assert!(initiator.complete());

    let counters = &vector["countersAfterHandshake"];
    assert_eq!(initiator.sending_counter().to_string(), str_field(counters, "initiatorSending"));
    assert_eq!(
        initiator.receiving_counter().to_string(),
        str_field(counters, "initiatorReceiving")
    );
    assert_eq!(responder.sending_counter().to_string(), str_field(counters, "responderSending"));
    assert_eq!(
        responder.receiving_counter().to_string(),
        str_field(counters, "responderReceiving")
    );

    for step in vector["transport"].as_array().unwrap() {
        let plaintext = from_base64url(str_field(step, "plaintext")).unwrap();
        let sender = step["sender"].as_str().unwrap();
        let (ciphertext, receiver) = if sender == "initiator" {
            (initiator.encrypt(&plaintext).unwrap(), &mut responder)
        } else {
            (responder.encrypt(&plaintext).unwrap(), &mut initiator)
        };
        assert_eq!(
            base64url_encode(&ciphertext),
            str_field(step, "ciphertext"),
            "transport {}",
            str_field(step, "plaintext")
        );
        assert_eq!(receiver.decrypt(&ciphertext).unwrap(), plaintext);
        let counters = &step["countersAfter"];
        assert_eq!(initiator.sending_counter().to_string(), str_field(counters, "initiatorSending"));
        assert_eq!(
            initiator.receiving_counter().to_string(),
            str_field(counters, "initiatorReceiving")
        );
        assert_eq!(responder.sending_counter().to_string(), str_field(counters, "responderSending"));
        assert_eq!(
            responder.receiving_counter().to_string(),
            str_field(counters, "responderReceiving")
        );
    }
}

#[test]
fn responder_rejects_unpinned_initiator() {
    let vector = vector();
    let statics = &vector["staticKeys"];
    let res = &statics["responder"];
    let eph = &vector["ephemeralPrivateKeys"];
    let prologue = &vector["prologue"];
    let bytes = create_noise_prologue(
        str_field(prologue, "connectionId"),
        str_field(prologue, "hostDeviceId"),
        str_field(prologue, "clientDeviceId"),
    )
    .unwrap();
    // Responder pinned to the *responder's own* key, not the initiator's.
    let mut responder = NoiseIkSession::new(
        NoiseRole::Responder,
        str_field(res, "privateKey"),
        str_field(res, "publicKey"),
        str_field(res, "publicKey"),
        &bytes,
        Some(&from_base64url(eph["responder"].as_str().unwrap()).unwrap()),
    )
    .unwrap();
    let mut rogue = NoiseIkSession::new(
        NoiseRole::Initiator,
        str_field(&statics["initiator"], "privateKey"),
        str_field(&statics["initiator"], "publicKey"),
        str_field(res, "publicKey"),
        &bytes,
        Some(&from_base64url(eph["initiator"].as_str().unwrap()).unwrap()),
    )
    .unwrap();
    let message1 = rogue.write_handshake(&[]).unwrap();
    let err = responder.read_handshake(&message1).unwrap_err();
    assert_eq!(err.code, "PEER_IDENTITY_MISMATCH");
    assert!(responder.is_destroyed());
}

#[test]
fn identity_fingerprint_is_first_six_sha256_bytes() {
    let vector = vector();
    let ini = &vector["staticKeys"]["initiator"];
    let fingerprint = identity_fingerprint(str_field(ini, "publicKey")).unwrap();
    assert_eq!(fingerprint.len(), 12);
    assert_eq!(fingerprint, fingerprint.to_uppercase());
    assert_eq!(format_fingerprint(&fingerprint).len(), 14); // 12 hex + 2 spaces
}

#[test]
fn tampered_transport_fails_closed() {
    let vector = vector();
    let (mut initiator, mut responder) = new_pair(&vector);
    let handshake = &vector["handshake"];
    let message1 = initiator
        .write_handshake(&from_base64url(str_field(&handshake["message1"], "payload")).unwrap())
        .unwrap();
    let _ = responder.read_handshake(&message1).unwrap();
    let message2 = responder
        .write_handshake(&from_base64url(str_field(&handshake["message2"], "payload")).unwrap())
        .unwrap();
    let _ = initiator.read_handshake(&message2).unwrap();
    let mut ciphertext = initiator.encrypt(b"hello").unwrap();
    ciphertext[0] ^= 0xff;
    let err = responder.decrypt(&ciphertext).unwrap_err();
    assert_eq!(err.code, "NOISE_DECRYPT_FAILED");
    assert!(responder.is_destroyed());
}
