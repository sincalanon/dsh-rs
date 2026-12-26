//! Remote transport stack, ported from `packages/dsh_remote`:
//! Relay WS, WebRTC, Noise IK, `RemoteTunnelCarrier`, backup and remote
//! WebUI.
//!
//! Ported so far:
//! * [`crypto`] — `Noise_IK_25519_ChaChaPoly_SHA256` handshake and
//!   transport, reproducing the upstream golden vectors.
//!
//! Still to port: protocol messages/control, relay channel, gateway
//! dial/session, secure channel, RPC client, tunnel carrier, account and
//! device pairing, session transfer, WebRTC transport.

pub mod backup_store;
pub mod control;
pub mod control_lease;
pub mod dsh_web;
pub mod crypto;
pub mod gateway;
pub mod gateway_cache;
pub mod pairing;
pub mod p2p_upgrade;
pub mod peer_connection;
pub mod rtc_chunking;
pub mod gateway_relay;
pub mod protocol;
pub mod relay_transport;
pub mod session_transfer;
pub mod remote_account;
pub mod secret_store;
pub mod server_api;
pub mod rpc_client;
pub mod secure_channel;
pub mod transport;
pub mod tunnel_carrier;
pub mod webrtc_peer;
pub mod webrtc_transport;

pub use crypto::{
    base64url_encode, constant_time_equals, create_noise_prologue, from_base64url,
    format_fingerprint, identity_fingerprint, x25519, NoiseError, NoiseIkSession, NoiseResult,
    NoiseRole, X25519KeyPair, MAX_NOISE_MESSAGE_BYTES, NOISE_IK_PROTOCOL,
};
