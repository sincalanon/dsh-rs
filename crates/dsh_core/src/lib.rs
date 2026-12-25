//! Rust core for the DSH Go client, ported from `packages/dsh_client`.
//!
//! Layering mirrors the Dart original:
//! * [`carrier`] — pluggable transport (`HttpCarrier` over `POST /api/*`
//!   and the `/api/remote.mux` WebSocket; `dsh_remote` adds the encrypted
//!   tunnel carrier).
//! * [`rpc`] — unary Typert Remote calls (`endpoint` + named wire `args`).
//! * [`mux`] — logical streams over one physical link: `$events` ready
//!   handshake, generations, reconnect backoff, pending approvals.
//! * [`connection`] — launch-token login, authority-bound cookie, HTTP and
//!   WebSocket exchanges, never an `Origin` header.
//! * [`model`] — `$events` host event parsing.
//! * [`error`] — typed failures: Host decisions vs pipe failures.
//! * [`json`] — tolerant JSON readers; never crash on a newer Host.

pub mod carrier;
pub mod connection;
pub mod error;
pub mod json;
pub mod model;
pub mod mux;
pub mod rpc;

pub use error::{DshError, DshResult, RemoteError};
pub use rpc::{DshRpc, RpcResult};
pub use mux::{ConnectionState, DshMux, MuxGeneration, MuxReadyWait, MuxStream, StreamEvent};
pub use carrier::{Carrier, HttpCarrier, MuxLink, MuxOptions, HOST_EVENTS_ENDPOINT, REMOTE_MUX_PATH};
pub use connection::{DshConnection, DshCookie, DshHealth, DshHttpResponse, DshLaunchUrl};
pub use model::HostEvent;
