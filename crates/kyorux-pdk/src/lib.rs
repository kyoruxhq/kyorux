//! Plugin development kit: plugin traits, request context and shared state.
//!
//! The API mirrors the Kong PDK so Lua plugins can be ported mechanically.
//! See `PORTING.md` at the repository root for the Lua to Rust equivalences.

pub mod body;
mod build_settings;
pub mod client;
mod cluster_counters;
pub mod cookies;
mod ctx;
mod entities;
pub mod errors;
mod flow;
mod key_auth_encryption;
mod log;
mod plugin;
pub mod queue;
pub mod schema;
mod shared_dict;
mod wasm_counters;
pub use wasm_counters::WasmCounters;
pub mod state;
mod tasks;
pub mod tracing;
mod trust;
pub mod vault;

pub use build_settings::{BuildSettings, LuaMode, LuaSettings};
pub use cluster_counters::{ClusterCounter, ClusterCounters, ClusterPeriod, ClusterTable};
pub use ctx::{
    ArgumentLimits, ClientState, Consumer, Credential, HOP_BY_HOP_HEADERS, HttpCtx, LogContext,
    RequestInfo, ResponseHead, ResponseSource, RouteRef, UpstreamRequest, normalized_header_name,
};
pub use entities::{EntityStore, MemoryStore};
pub use flow::{Flow, LocalBody, LocalResponse};
pub use key_auth_encryption::KeyAuthEncryption;
pub use log::{LogDetails, LogFields, record_skipped_wasm_log, skipped_wasm_logs};
pub use plugin::{
    ConfigError, InstrumentedPhases, LogTask, PdkError, PdkResult, PluginFactory, PluginInstance,
    PluginScope, PluginSupport, StreamAttempt, StreamLog,
};
pub use schema::DefaultsProfile;
pub use shared_dict::{SharedDict, SharedDicts};
pub use tasks::RevisionTasks;
pub use trust::{ClientTls, ClientTrust};
