//! Noise_IK_25519_ChaChaPoly_SHA256 for ds-harness-remote, ported from
//! `packages/dsh_remote`'s `noise_ik.dart`. The IK state machine
//! (Noise Protocol Framework revision 34) must reproduce the upstream
//! golden vectors byte for byte (see `test/noise_test.dart`).
//!
//! IK pattern:
//! ```text
//! <- s
//! ...
//! -> e, es, s, ss
//! <- e, ee, se
//! ```
//! The client is the initiator, the Host the responder; both handshake
//! payloads are empty in production.

use base64::Engine;
use chacha20poly1305::{aead::{Aead, Payload}, ChaCha20Poly1305, KeyInit, Nonce};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::fmt;
use x25519_dalek::{PublicKey, StaticSecret};

pub const NOISE_IK_PROTOCOL: &str = "Noise_IK_25519_ChaChaPoly_SHA256";

/// Noise transport messages are capped at 65535 bytes including the tag.
pub const MAX_NOISE_MESSAGE_BYTES: usize = 65535;
const TAG_BYTES: usize = 16;
const DH_LEN: usize = 32;
/// Highest nonce used before the session must be rebuilt (2^64-1 is
/// reserved by Noise; stop well before).
const MAX_NONCE: u64 = 0x3fffffffffffffff;

/// Noise session failures. `code` mirrors the Dart `NoiseSessionError`
/// codes: `INVALID_KEY`, `NOISE_HANDSHAKE_ORDER`, `NOISE_ALREADY_READY`,
/// `NOISE_NOT_READY`, `NOISE_DESTROYED`, `NOISE_DECRYPT_FAILED`,
/// `NOISE_MESSAGE_INVALID`, `NOISE_NONCE_EXHAUSTED`,
/// `PEER_IDENTITY_MISMATCH`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoiseError {
    pub code: &'static str,
    pub message: String,
}

impl NoiseError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        NoiseError {
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for NoiseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NoiseSessionError({}): {}", self.code, self.message)
    }
}

impl std::error::Error for NoiseError {}

pub type NoiseResult<T> = Result<T, NoiseError>;

// ---------------------------------------------------------------------------
// X25519

/// Raw X25519 key pair. `private_key` is stored as generated (unclamped);
/// clamping happens inside the scalar multiplication.
#[derive(Clone)]
pub struct X25519KeyPair {
    pub private_key: [u8; DH_LEN],
    pub public_key: [u8; DH_LEN],
}

impl X25519KeyPair {
    pub fn from_private_key(private_key: &[u8]) -> NoiseResult<Self> {
        if private_key.len() != DH_LEN {
            return Err(NoiseError::new(
                "INVALID_KEY",
                "X25519 private keys must be 32 bytes.",
            ));
        }
        let mut bytes = [0u8; DH_LEN];
        bytes.copy_from_slice(private_key);
        let secret = StaticSecret::from(bytes);
        Ok(X25519KeyPair {
            private_key: bytes,
            public_key: PublicKey::from(&secret).to_bytes(),
        })
    }

    pub fn generate() -> Self {
        let secret = StaticSecret::random_from_rng(rand::thread_rng());
        X25519KeyPair {
            private_key: secret.to_bytes(),
            public_key: PublicKey::from(&secret).to_bytes(),
        }
    }

    pub fn public_key_base64url(&self) -> String {
        base64url_encode(&self.public_key)
    }

    pub fn private_key_base64url(&self) -> String {
        base64url_encode(&self.private_key)
    }
}

/// X25519(k, u). Rejects an all-zero result (low-order peer point) unless
/// `allow_zero`.
pub fn x25519(private_key: &[u8], public_key: &[u8], allow_zero: bool) -> NoiseResult<[u8; DH_LEN]> {
    if private_key.len() != DH_LEN || public_key.len() != DH_LEN {
        return Err(NoiseError::new("INVALID_KEY", "X25519 keys must be 32 bytes."));
    }
    let mut secret_bytes = [0u8; DH_LEN];
    secret_bytes.copy_from_slice(private_key);
    let mut public_bytes = [0u8; DH_LEN];
    public_bytes.copy_from_slice(public_key);
    let secret = StaticSecret::from(secret_bytes);
    let public = PublicKey::from(public_bytes);
    let shared = secret.diffie_hellman(&public);
    let bytes = shared.as_bytes();
    if !allow_zero && bytes.iter().all(|b| *b == 0) {
        return Err(NoiseError::new(
            "INVALID_KEY",
            "X25519 produced a low-order shared secret.",
        ));
    }
    Ok(*bytes)
}

/// Display fingerprint of an identity key: first 6 bytes of SHA-256 as 12
/// upper-case hex digits (upstream `identityFingerprint`).
pub fn identity_fingerprint(public_key_base64url: &str) -> NoiseResult<String> {
    let bytes = from_base64url(public_key_base64url)?;
    let digest = Sha256::digest(&bytes);
    Ok(digest[..6]
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect())
}

/// Same fingerprint grouped for reading aloud: `ABCD EF01 2345`.
pub fn format_fingerprint(fingerprint: &str) -> String {
    fingerprint
        .as_bytes()
        .chunks(4)
        .map(|chunk| std::str::from_utf8(chunk).unwrap_or(""))
        .collect::<Vec<_>>()
        .join(" ")
}

// ---------------------------------------------------------------------------
// Noise primitives (Noise spec §4-§5)

fn hash(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&Sha256::digest(data));
    out
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    let result = mac.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result.into_bytes());
    out
}

/// HKDF(chaining_key, input_key_material, 2) from Noise §4.3.
fn hkdf2(chaining_key: &[u8], input_key_material: &[u8]) -> ([u8; 32], [u8; 32]) {
    let temp_key = hmac_sha256(chaining_key, input_key_material);
    let output1 = hmac_sha256(&temp_key, &[0x01]);
    let mut output2_input = Vec::with_capacity(33);
    output2_input.extend_from_slice(&output1);
    output2_input.push(0x02);
    let output2 = hmac_sha256(&temp_key, &output2_input);
    (output1, output2)
}

#[derive(Clone)]
struct CipherState {
    key: Option<[u8; 32]>,
    nonce: u64,
}

impl CipherState {
    fn new() -> Self {
        CipherState { key: None, nonce: 0 }
    }

    fn with_key(key: [u8; 32]) -> Self {
        CipherState {
            key: Some(key),
            nonce: 0,
        }
    }

    fn initialize_key(&mut self, key: [u8; 32]) {
        self.key = Some(key);
        self.nonce = 0;
    }

    fn nonce_bytes(n: u64) -> [u8; 12] {
        let mut buf = [0u8; 12];
        buf[4..8].copy_from_slice(&((n & 0xffffffff) as u32).to_le_bytes());
        buf[8..12].copy_from_slice(&(((n >> 32) & 0xffffffff) as u32).to_le_bytes());
        buf
    }

    fn encrypt_with_ad(&mut self, ad: &[u8], plaintext: &[u8]) -> NoiseResult<Vec<u8>> {
        let Some(key) = self.key else {
            return Ok(plaintext.to_vec());
        };
        if self.nonce >= MAX_NONCE {
            return Err(NoiseError::new(
                "NOISE_NONCE_EXHAUSTED",
                "The Noise nonce space is exhausted.",
            ));
        }
        let cipher = ChaCha20Poly1305::new(&key.into());
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&Self::nonce_bytes(self.nonce)),
                Payload { msg: plaintext, aad: ad },
            )
            .map_err(|_| NoiseError::new("NOISE_DECRYPT_FAILED", "Noise encryption failed."))?;
        self.nonce += 1;
        Ok(ciphertext)
    }

    fn decrypt_with_ad(&mut self, ad: &[u8], ciphertext: &[u8]) -> NoiseResult<Vec<u8>> {
        let Some(key) = self.key else {
            return Ok(ciphertext.to_vec());
        };
        if ciphertext.len() < TAG_BYTES {
            return Err(NoiseError::new(
                "NOISE_MESSAGE_INVALID",
                "Noise ciphertext is shorter than its tag.",
            ));
        }
        if self.nonce >= MAX_NONCE {
            return Err(NoiseError::new(
                "NOISE_NONCE_EXHAUSTED",
                "The Noise nonce space is exhausted.",
            ));
        }
        let cipher = ChaCha20Poly1305::new(&key.into());
        let plaintext = cipher
            .decrypt(
                Nonce::from_slice(&Self::nonce_bytes(self.nonce)),
                Payload {
                    msg: ciphertext,
                    aad: ad,
                },
            )
            .map_err(|_| {
                NoiseError::new(
                    "NOISE_DECRYPT_FAILED",
                    "Noise message authentication failed.",
                )
            })?;
        self.nonce += 1;
        Ok(plaintext)
    }
}

struct SymmetricState {
    ck: [u8; 32],
    h: Vec<u8>,
    cipher: CipherState,
}

impl SymmetricState {
    fn new(protocol_name: &str) -> Self {
        let name = protocol_name.as_bytes();
        let h = if name.len() <= 32 {
            let mut buf = [0u8; 32];
            buf[..name.len()].copy_from_slice(name);
            buf
        } else {
            hash(name)
        };
        SymmetricState {
            ck: h,
            h: h.to_vec(),
            cipher: CipherState::new(),
        }
    }

    fn mix_key(&mut self, input_key_material: &[u8]) {
        let (ck, temp_key) = hkdf2(&self.ck, input_key_material);
        self.ck = ck;
        self.cipher.initialize_key(temp_key);
    }

    fn mix_hash(&mut self, data: &[u8]) {
        let mut combined = Vec::with_capacity(self.h.len() + data.len());
        combined.extend_from_slice(&self.h);
        combined.extend_from_slice(data);
        self.h = hash(&combined).to_vec();
    }

    fn encrypt_and_hash(&mut self, plaintext: &[u8]) -> NoiseResult<Vec<u8>> {
        let ciphertext = self.cipher.encrypt_with_ad(&self.h, plaintext)?;
        self.mix_hash(&ciphertext);
        Ok(ciphertext)
    }

    fn decrypt_and_hash(&mut self, ciphertext: &[u8]) -> NoiseResult<Vec<u8>> {
        let plaintext = self.cipher.decrypt_with_ad(&self.h, ciphertext)?;
        self.mix_hash(ciphertext);
        Ok(plaintext)
    }

    fn split(&self) -> (CipherState, CipherState) {
        let (k1, k2) = hkdf2(&self.ck, &[]);
        (CipherState::with_key(k1), CipherState::with_key(k2))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoiseRole {
    Initiator,
    Responder,
}

/// A narrow DSH Remote Noise session: only the fixed v1 IK suite, and the
/// remote static key must equal the locally pinned one before transport
/// messages can be used.
pub struct NoiseIkSession {
    role: NoiseRole,
    expected_remote_static: [u8; DH_LEN],
    ephemeral_seed: Option<Vec<u8>>,
    static_key: X25519KeyPair,
    symmetric: SymmetricState,
    ephemeral: Option<X25519KeyPair>,
    remote_ephemeral: Option<Vec<u8>>,
    remote_static: Option<Vec<u8>>,
    message_index: usize,
    send: Option<CipherState>,
    receive: Option<CipherState>,
    destroyed: bool,
}

impl NoiseIkSession {
    pub fn new(
        role: NoiseRole,
        local_private_key: &str,
        local_public_key: &str,
        remote_public_key: &str,
        prologue: &[u8],
        ephemeral_private_key: Option<&[u8]>,
    ) -> NoiseResult<Self> {
        let private = require_key(local_private_key, "local private key")?;
        let public = require_key(local_public_key, "local public key")?;
        let expected_remote_static_vec = require_key(remote_public_key, "remote public key")?;
        let mut expected_remote_static = [0u8; DH_LEN];
        expected_remote_static.copy_from_slice(&expected_remote_static_vec);
        let static_key = X25519KeyPair::from_private_key(&private)?;
        if !constant_time_equals(&static_key.public_key, &public) {
            return Err(NoiseError::new(
                "INVALID_KEY",
                "The local public key does not match the private key.",
            ));
        }
        let mut session = NoiseIkSession {
            role,
            expected_remote_static,
            ephemeral_seed: ephemeral_private_key.map(|s| s.to_vec()),
            static_key,
            symmetric: SymmetricState::new(NOISE_IK_PROTOCOL),
            ephemeral: None,
            remote_ephemeral: None,
            remote_static: None,
            message_index: 0,
            send: None,
            receive: None,
            destroyed: false,
        };
        session.symmetric.mix_hash(prologue);
        // Pre-message `<- s`: the responder's static key is known to both sides.
        let pre_message = if role == NoiseRole::Initiator {
            session.expected_remote_static
        } else {
            session.static_key.public_key
        };
        session.symmetric.mix_hash(&pre_message);
        Ok(session)
    }

    pub fn protocol(&self) -> &'static str {
        NOISE_IK_PROTOCOL
    }

    pub fn complete(&self) -> bool {
        self.send.is_some()
    }

    pub fn is_destroyed(&self) -> bool {
        self.destroyed
    }

    /// Whether the next handshake step is ours to write.
    pub fn can_write_handshake(&self) -> NoiseResult<bool> {
        self.assert_live()?;
        Ok(!self.complete() && self.is_write_turn())
    }

    fn is_write_turn(&self) -> bool {
        (self.message_index == 0) == (self.role == NoiseRole::Initiator)
    }

    /// Writes the next handshake message (message 1 for the initiator,
    /// message 2 for the responder).
    pub fn write_handshake(&mut self, payload: &[u8]) -> NoiseResult<Vec<u8>> {
        self.assert_handshake(false)?;
        let result = self.write_handshake_inner(payload);
        if result.is_err() {
            self.destroy();
        }
        result
    }

    fn write_handshake_inner(&mut self, payload: &[u8]) -> NoiseResult<Vec<u8>> {
        let ephemeral = match &self.ephemeral_seed {
            None => X25519KeyPair::generate(),
            Some(seed) => X25519KeyPair::from_private_key(seed)?,
        };
        let mut out = Vec::new();
        out.extend_from_slice(&ephemeral.public_key);
        self.symmetric.mix_hash(&ephemeral.public_key);
        if self.role == NoiseRole::Initiator {
            // -> e, es, s, ss
            let es = x25519(&ephemeral.private_key, &self.expected_remote_static, false)?;
            self.symmetric.mix_key(&es);
            out.extend_from_slice(&self.symmetric.encrypt_and_hash(&self.static_key.public_key)?);
            let ss = x25519(&self.static_key.private_key, &self.expected_remote_static, false)?;
            self.symmetric.mix_key(&ss);
        } else {
            // <- e, ee, se
            let remote_ephemeral = self.remote_ephemeral.clone().ok_or_else(|| {
                NoiseError::new("NOISE_HANDSHAKE_ORDER", "Responder wrote before reading message 1.")
            })?;
            let remote_static = self.remote_static.clone().ok_or_else(|| {
                NoiseError::new("NOISE_HANDSHAKE_ORDER", "Responder wrote before reading message 1.")
            })?;
            let ee = x25519(&ephemeral.private_key, &remote_ephemeral, false)?;
            self.symmetric.mix_key(&ee);
            let se = x25519(&ephemeral.private_key, &remote_static, false)?;
            self.symmetric.mix_key(&se);
        }
        self.ephemeral = Some(ephemeral);
        out.extend_from_slice(&self.symmetric.encrypt_and_hash(payload)?);
        if out.len() > MAX_NOISE_MESSAGE_BYTES {
            return Err(NoiseError::new(
                "NOISE_MESSAGE_INVALID",
                "Noise handshake message is too large.",
            ));
        }
        self.message_index += 1;
        self.finish_if_ready()?;
        Ok(out)
    }

    /// Opens only message one for an asynchronous recipient that does not know
    /// the sender yet. The caller must bind the returned sender key to an
    /// independently verified identity before acting on the payload. No
    /// transport is created.
    pub fn open_first_message(
        recipient: &X25519KeyPair,
        prologue: &[u8],
        message: &[u8],
    ) -> NoiseResult<(Vec<u8>, Vec<u8>)> {
        check_handshake_size(message, NoiseRole::Responder)?;
        let mut symmetric = SymmetricState::new(NOISE_IK_PROTOCOL);
        symmetric.mix_hash(prologue);
        symmetric.mix_hash(&recipient.public_key);
        let ephemeral = &message[..DH_LEN];
        symmetric.mix_hash(ephemeral);
        open_initiator_message(&mut symmetric, recipient, ephemeral, message)
    }

    /// Reads the peer's handshake message and returns its payload.
    pub fn read_handshake(&mut self, message: &[u8]) -> NoiseResult<Vec<u8>> {
        self.assert_handshake(true)?;
        let result = self.read_handshake_inner(message);
        if result.is_err() {
            self.destroy();
        }
        result
    }

    fn read_handshake_inner(&mut self, message: &[u8]) -> NoiseResult<Vec<u8>> {
        check_handshake_size(message, self.role)?;
        let remote_ephemeral = message[..DH_LEN].to_vec();
        self.symmetric.mix_hash(&remote_ephemeral);
        let payload = if self.role == NoiseRole::Responder {
            let (payload, sender) = open_initiator_message(
                &mut self.symmetric,
                &self.static_key.clone(),
                &remote_ephemeral,
                message,
            )?;
            self.remote_static = Some(sender.clone());
            self.verify_remote_static(Some(&sender))?;
            payload
        } else {
            // <- e, ee, se
            self.remote_static = Some(self.expected_remote_static.to_vec());
            let ephemeral = self.ephemeral.as_ref().ok_or_else(|| {
                NoiseError::new("NOISE_HANDSHAKE_ORDER", "Initiator read before writing message 1.")
            })?;
            let ee = x25519(&ephemeral.private_key, &remote_ephemeral, false)?;
            self.symmetric.mix_key(&ee);
            let se = x25519(&self.static_key.private_key, &remote_ephemeral, false)?;
            self.symmetric.mix_key(&se);
            self.symmetric.decrypt_and_hash(&message[DH_LEN..])?
        };
        self.remote_ephemeral = Some(remote_ephemeral);
        self.message_index += 1;
        self.finish_if_ready()?;
        Ok(payload)
    }

    /// Encrypts one transport message (≤ 65519 bytes of plaintext).
    pub fn encrypt(&mut self, plaintext: &[u8]) -> NoiseResult<Vec<u8>> {
        self.assert_live()?;
        let Some(send) = self.send.as_mut() else {
            return Err(NoiseError::new(
                "NOISE_NOT_READY",
                "The Noise handshake is not complete.",
            ));
        };
        if plaintext.len() + TAG_BYTES > MAX_NOISE_MESSAGE_BYTES {
            return Err(NoiseError::new(
                "NOISE_MESSAGE_INVALID",
                "Noise transport plaintext is too large.",
            ));
        }
        send.encrypt_with_ad(&[], plaintext)
    }

    /// Decrypts the next transport message. Duplicated, reordered, truncated
    /// or forged messages fail authentication; the session is then destroyed
    /// (fail closed).
    pub fn decrypt(&mut self, ciphertext: &[u8]) -> NoiseResult<Vec<u8>> {
        self.assert_live()?;
        let Some(receive) = self.receive.as_mut() else {
            return Err(NoiseError::new(
                "NOISE_NOT_READY",
                "The Noise handshake is not complete.",
            ));
        };
        let result = (|| {
            if ciphertext.len() > MAX_NOISE_MESSAGE_BYTES {
                return Err(NoiseError::new(
                    "NOISE_MESSAGE_INVALID",
                    "Noise transport message is too large.",
                ));
            }
            receive.decrypt_with_ad(&[], ciphertext)
        })();
        if result.is_err() {
            self.destroy();
        }
        result
    }

    /// Nonce of the next message this side sends (0 after the handshake).
    pub fn sending_counter(&self) -> u64 {
        self.send.as_ref().map(|c| c.nonce).unwrap_or(0)
    }

    /// Nonce the next received message must carry.
    pub fn receiving_counter(&self) -> u64 {
        self.receive.as_ref().map(|c| c.nonce).unwrap_or(0)
    }

    /// Remote static key learned or confirmed by the handshake.
    pub fn remote_static(&self) -> Option<Vec<u8>> {
        self.remote_static.clone()
    }

    pub fn destroy(&mut self) {
        if self.destroyed {
            return;
        }
        self.destroyed = true;
        self.expected_remote_static = [0; DH_LEN];
        self.ephemeral_seed = None;
        self.ephemeral = None;
        self.remote_ephemeral = None;
        self.remote_static = None;
        self.send = None;
        self.receive = None;
    }

    fn finish_if_ready(&mut self) -> NoiseResult<()> {
        if self.message_index < 2 {
            return Ok(());
        }
        let remote = self.remote_static.clone();
        self.verify_remote_static(remote.as_deref())?;
        let (c1, c2) = self.symmetric.split();
        if self.role == NoiseRole::Initiator {
            self.send = Some(c1);
            self.receive = Some(c2);
        } else {
            self.send = Some(c2);
            self.receive = Some(c1);
        }
        Ok(())
    }

    fn verify_remote_static(&mut self, actual: Option<&[u8]>) -> NoiseResult<()> {
        if !actual.is_some_and(|a| constant_time_equals(a, &self.expected_remote_static)) {
            self.destroy();
            return Err(NoiseError::new(
                "PEER_IDENTITY_MISMATCH",
                "The Noise peer static key does not match local trust.",
            ));
        }
        Ok(())
    }

    fn assert_handshake(&self, reading: bool) -> NoiseResult<()> {
        self.assert_live()?;
        if self.complete() {
            return Err(NoiseError::new(
                "NOISE_ALREADY_READY",
                "The Noise handshake is already complete.",
            ));
        }
        if self.is_write_turn() == reading {
            return Err(NoiseError::new(
                "NOISE_HANDSHAKE_ORDER",
                "The Noise handshake message arrived out of order.",
            ));
        }
        Ok(())
    }

    fn assert_live(&self) -> NoiseResult<()> {
        if self.destroyed {
            return Err(NoiseError::new(
                "NOISE_DESTROYED",
                "The Noise session is closed.",
            ));
        }
        Ok(())
    }
}

fn check_handshake_size(message: &[u8], role: NoiseRole) -> NoiseResult<()> {
    if message.len() > MAX_NOISE_MESSAGE_BYTES {
        return Err(NoiseError::new(
            "NOISE_MESSAGE_INVALID",
            "Noise handshake message is too large.",
        ));
    }
    let minimum = match role {
        NoiseRole::Responder => DH_LEN + DH_LEN + TAG_BYTES + TAG_BYTES,
        NoiseRole::Initiator => DH_LEN + TAG_BYTES,
    };
    if message.len() < minimum {
        return Err(NoiseError::new(
            "NOISE_MESSAGE_INVALID",
            "Noise handshake message is truncated.",
        ));
    }
    Ok(())
}

fn open_initiator_message(
    symmetric: &mut SymmetricState,
    recipient: &X25519KeyPair,
    ephemeral: &[u8],
    message: &[u8],
) -> NoiseResult<(Vec<u8>, Vec<u8>)> {
    // -> e, es, s, ss
    const PAYLOAD_OFFSET: usize = DH_LEN * 2 + TAG_BYTES;
    let es = x25519(&recipient.private_key, ephemeral, false)?;
    symmetric.mix_key(&es);
    let sender = symmetric.decrypt_and_hash(&message[DH_LEN..PAYLOAD_OFFSET])?;
    let ss = x25519(&recipient.private_key, &sender, false)?;
    symmetric.mix_key(&ss);
    let payload = symmetric.decrypt_and_hash(&message[PAYLOAD_OFFSET..])?;
    Ok((payload, sender))
}

fn require_key(value: &str, label: &str) -> NoiseResult<Vec<u8>> {
    let key = from_base64url(value).map_err(|_| {
        NoiseError::new("INVALID_KEY", format!("{label} is not base64url."))
    })?;
    if key.len() != DH_LEN {
        return Err(NoiseError::new(
            "INVALID_KEY",
            format!("{label} must be a 32-byte X25519 key."),
        ));
    }
    Ok(key)
}

/// UTF-8 `DSH-REMOTE\0v=1\0connection=<id>\0host=<id>\0client=<id>`: binds
/// the handshake to protocol v1, the Server connection and both devices.
pub fn create_noise_prologue(
    connection_id: &str,
    host_device_id: &str,
    client_device_id: &str,
) -> NoiseResult<Vec<u8>> {
    for (name, value) in [
        ("connectionId", connection_id),
        ("hostDeviceId", host_device_id),
        ("clientDeviceId", client_device_id),
    ] {
        if value.is_empty() || value.contains('\0') {
            return Err(NoiseError::new(
                "INVALID_KEY",
                format!("{name} is not safe for a Noise prologue"),
            ));
        }
    }
    Ok(format!(
        "DSH-REMOTE\0v=1\0connection={connection_id}\0host={host_device_id}\0client={client_device_id}"
    )
    .into_bytes())
}

// ---------------------------------------------------------------------------
// base64url helpers (unpadded, RFC 4648 §5)

pub fn base64url_encode(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

pub fn from_base64url(value: &str) -> NoiseResult<Vec<u8>> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(value)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(value))
        .map_err(|_| NoiseError::new("INVALID_KEY", "invalid base64url"))
}

pub fn constant_time_equals(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
