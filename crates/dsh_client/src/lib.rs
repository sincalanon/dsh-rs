//! Typed domain APIs over [`dsh_core`], ported from `packages/dsh_client`.
//!
//! Layers, lowest first:
//! * [`dsh_core`] — carrier, RPC, mux, connection, host events.
//! * [`DshClient`] — sessions, prompts, history, live `watch()`, approvals,
//!   questions, commands, workspaces.
//! * [`model`] — session summaries, projections, durable log events,
//!   snapshots, assistant-stream frames, approval/question requests.
//!
//! Not yet ported: subagent routing, file upload staging, attachment reads,
//! background list reads, activation, model/provider APIs, `session/control`
//! watch, `ChatTranscript` reducer, companion/hive/agent-backend APIs.

pub mod agent_backends;
pub mod agent_team;
pub mod agent_channel;
pub mod agent_feeds;
pub mod agent_remote;
pub mod channels;
pub mod client;
pub mod companion;
pub mod device_hub;
pub mod files;
pub mod goals;
pub mod hive;
pub mod hive_feed;
pub mod market;
pub mod messages;
pub mod model;
pub mod plugins;
pub mod providers;
pub mod session_deletion;
pub mod session_export;
pub mod speech;
pub mod todos;
pub mod transcript;
pub mod workspaces;

pub use client::{DshClient, SessionArchiveFilter, WatchOptions};
pub use model::*;
