use std::sync::Arc;

use async_trait::async_trait;

use crate::{Flow, HttpCtx, LogContext};

/// Error from a phase handler. The proxy applies the phase's error behavior
/// and logs the cause.
#[derive(Debug, thiserror::Error)]
pub enum PdkError {
    #[error("{0}")]
    Internal(String),
    #[error("plugin panicked")]
    PluginPanicked,
    #[error("{0}")]
    WasmPhase(String),
    #[error("no WebAssembly plugin instance available")]
    WasmPoolExhausted,
}

pub type PdkResult<T> = Result<T, PdkError>;

/// A configuration validation error, with the path of the offending field
/// relative to the plugin `config` (for example `config.minute`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    pub path: String,
    pub message: String,
}

impl ConfigError {
    pub fn new(path: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            message: message.into(),
        }
    }
}

/// Entity scope of the configured plugin. An unset ID means the plugin is
/// unrestricted for that entity type.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginScope {
    pub route_id: Option<String>,
    pub service_id: Option<String>,
    pub consumer_id: Option<String>,
}

pub enum PluginSupport {
    Native(Arc<dyn PluginInstance>),
    /// A valid configuration that requires the Lua chain.
    Sidecar(&'static str),
}

/// Static description of a plugin and the constructor of its instances.
///
/// Equivalent of a Kong plugin module (`handler.lua` metadata + `schema.lua`).
/// The factory validates the raw `config` once per configuration revision and
/// returns an instance holding the typed configuration.
pub trait PluginFactory: Send + Sync {
    /// Plugin name as used in declarative config (`key-auth`).
    fn name(&self) -> &'static str;
    /// Kong `PRIORITY`: higher runs first.
    fn priority(&self) -> i32;
    /// Kong `VERSION`.
    fn version(&self) -> &'static str;
    /// `consumer = typedefs.no_consumer` in the Kong schema: the plugin
    /// cannot be scoped to a consumer and ignores consumer-scoped lookups.
    fn no_consumer(&self) -> bool {
        false
    }
    /// Validate before requesting whole-route delegation.
    fn build_for_revision(
        &self,
        config: &serde_json::Value,
        scope: PluginScope,
        _plugin_id: &str,
        _protocols: &[&str],
    ) -> Result<PluginSupport, Vec<ConfigError>> {
        self.build(config, scope).map(PluginSupport::Native)
    }
    /// Validates `config` (defaults applied as in the Kong schema) and builds
    /// an instance. All errors found are returned, not only the first.
    fn build(
        &self,
        config: &serde_json::Value,
        scope: PluginScope,
    ) -> Result<Arc<dyn PluginInstance>, Vec<ConfigError>>;
}

/// Phases that have a handler and can produce an instrumentation span.
#[derive(Clone, Copy, Default)]
pub struct InstrumentedPhases {
    pub access: bool,
    pub header_filter: bool,
}

/// Bounded plugin work to run away from the response task during logging.
pub type LogTask = Box<dyn FnOnce() + Send>;

/// A configured plugin. One instance exists per plugin entity per revision and
/// is shared by all requests, so it must be `Send + Sync`.
/// Keep shared state consistent across unwinds. Recover poisoned locks only
/// when the protected state is known to be valid or can be safely rebuilt.
///
/// The buffered `response` phase is not implemented.
#[async_trait]
pub trait PluginInstance: Send + Sync {
    /// Called once per enabled instance when building a revision.
    fn init(&self, _tasks: &mut crate::RevisionTasks) -> PdkResult<()> {
        Ok(())
    }
    fn instrumented_phases(&self) -> InstrumentedPhases {
        InstrumentedPhases::default()
    }

    fn has_certificate(&self) -> bool {
        false
    }

    fn certificate(
        &self,
        _server_name: Option<&str>,
        _shared: &mut http::Extensions,
    ) -> PdkResult<()> {
        Ok(())
    }

    fn has_rewrite(&self) -> bool {
        false
    }

    fn needs_rewrite_body(&self) -> bool {
        false
    }

    /// An access phase that waits on external I/O and can be cancelled on client close.
    fn may_suspend_access(&self) -> bool {
        false
    }

    /// Read the body before this instance enters access.
    fn needs_request_body(&self) -> bool {
        false
    }

    /// Opt in conditionally, for example when checking a session logout argument.
    fn needs_request_body_for(&self, _ctx: &HttpCtx) -> bool {
        self.needs_request_body()
    }

    /// Optional hard limit for a body read requested before access.
    fn request_body_limit(&self) -> Option<usize> {
        None
    }

    /// Check cumulative bytes while reading after access requested a size check.
    fn request_body_filter(
        &self,
        _ctx: &HttpCtx,
        _bytes_read: usize,
    ) -> Option<crate::LocalResponse> {
        None
    }

    async fn rewrite(&self, _ctx: &mut HttpCtx) -> PdkResult<Flow> {
        Ok(Flow::Continue)
    }

    async fn access(&self, _ctx: &mut HttpCtx) -> PdkResult<Flow> {
        Ok(Flow::Continue)
    }

    /// Return a stream status to close the connection during preread.
    fn preread(&self, _client: std::net::IpAddr) -> Option<u16> {
        None
    }

    fn stream_log(&self, _log: &StreamLog<'_>) {}

    /// Copy the original Service headers before filtering a proxied response.
    fn needs_service_response_headers(&self) -> bool {
        false
    }

    /// Runs with the downstream response head (`ctx.response`) filled in.
    fn header_filter(&self, _ctx: &mut HttpCtx) -> PdkResult<()> {
        Ok(())
    }

    /// Runs after all plugins have filtered the downstream response head.
    fn after_header_filter(&self, _ctx: &mut HttpCtx) {}

    /// Filters downstream body chunks when enabled by a header filter.
    fn body_filter(&self, _ctx: &mut HttpCtx, _chunk: &[u8], _end: bool) -> PdkResult<()> {
        Ok(())
    }

    /// Make matched route and service entities available in the revision store.
    fn needs_route_service_entities(&self) -> bool {
        false
    }

    /// Copy the final downstream headers for the log phase.
    fn needs_log_response_headers(&self) -> bool {
        false
    }

    /// Collect transport details for LogContext::serialize.
    fn needs_log_serialization(&self) -> bool {
        false
    }

    /// Runs once at completion for each plugin collected during access.
    /// Use `log.status` for the final status, including local and error responses.
    fn log(&self, _ctx: &HttpCtx, _log: &LogContext<'_>) {}

    fn log_mut(&self, ctx: &mut HttpCtx, log: &LogContext<'_>) {
        self.log(ctx, log);
    }

    fn log_task(&self, ctx: &mut HttpCtx, log: &LogContext<'_>) -> Option<LogTask> {
        self.log_mut(ctx, log);
        None
    }
}

/// Final stream session data for the log phase.
pub struct StreamLog<'a> {
    pub client: std::net::SocketAddr,
    pub started_at_ms: u64,
    pub route_id: Option<&'a str>,
    pub service_id: Option<&'a str>,
    pub attempts: &'a [StreamAttempt],
    pub route: Option<&'a str>,
    pub service: Option<&'a str>,
    pub status: u16,
    pub proxied: bool,
    pub elapsed: std::time::Duration,
    pub gateway_time: std::time::Duration,
    pub received: u64,
    pub sent: u64,
    pub serialized: Option<&'a serde_json::Value>,
}

pub struct StreamAttempt {
    pub address: std::net::SocketAddr,
    pub hostname: String,
    /// Time since the session began.
    pub started: std::time::Duration,
    pub selection: std::time::Duration,
    pub connected: std::time::Duration,
    pub failure: Option<u16>,
}
