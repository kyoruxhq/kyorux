//! Kong's bundled pre-function and post-function handlers.

mod pdk;
mod vault;
mod vm;
pub use vault::load as load_vaults;

use std::array;
use std::sync::Arc;

use async_trait::async_trait;
use kyorux_pdk::{
    BuildSettings, ConfigError, Flow, HttpCtx, LogContext, LuaMode, LuaSettings, PdkError,
    PdkResult, PluginFactory, PluginInstance, PluginScope, PluginSupport, schema::ConfigReader,
};
use mlua::chunk::ChunkMode;
use serde_json::Value;

pub use pdk::{IpTrust, Request};
pub(crate) use pdk::{MAX_COPY, headers, shared};
pub(crate) use vm::{TIME_LIMIT, compiler, template};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Certificate,
    Rewrite,
    Access,
    HeaderFilter,
    BodyFilter,
    Log,
}

impl Phase {
    const FIELDS: [&str; 6] = [
        "certificate",
        "rewrite",
        "access",
        "header_filter",
        "body_filter",
        "log",
    ];

    fn name(self) -> &'static str {
        Self::FIELDS[self as usize]
    }
}

pub enum Factory {
    Pre,
    Post,
}

impl PluginFactory for Factory {
    fn name(&self) -> &'static str {
        match self {
            Self::Pre => "pre-function",
            Self::Post => "post-function",
        }
    }

    fn priority(&self) -> i32 {
        match self {
            Self::Pre => 1_000_000,
            Self::Post => -1000,
        }
    }

    fn version(&self) -> &'static str {
        crate::KONG_VERSION
    }

    fn no_consumer(&self) -> bool {
        true
    }

    fn build_for_revision(
        &self,
        config: &Value,
        scope: PluginScope,
        _id: &str,
        protocols: &[&str],
    ) -> Result<PluginSupport, Vec<ConfigError>> {
        let instance = self.build(config, scope)?;
        if let Some(protocol) = protocols
            .iter()
            .find(|p| matches!(**p, "tcp" | "tls" | "tls_passthrough" | "udp"))
        {
            return Err(vec![ConfigError::new(
                "protocols",
                format!(
                    "{} does not support protocol '{protocol}' in Rust",
                    self.name()
                ),
            )]);
        }
        Ok(PluginSupport::Native(instance))
    }

    fn build(
        &self,
        config: &Value,
        _: PluginScope,
    ) -> Result<Arc<dyn PluginInstance>, Vec<ConfigError>> {
        let settings = BuildSettings::current().lua;
        if settings.mode == LuaMode::Off {
            return Err(vec![ConfigError::new(
                "config",
                "loading of untrusted Lua code disabled because 'untrusted_lua' config option is set to 'off'",
            )]);
        }
        validate_settings(&settings).map_err(|error| vec![ConfigError::new("config", error)])?;
        let lua = compiler().map_err(|e| vec![ConfigError::new("config", e.to_string())])?;
        let mut reader = ConfigReader::new(config);
        let mut chunks: [Vec<Vec<u8>>; 6] = array::from_fn(|_| Vec::new());
        let alias = reader.value("functions").filter(|v| !v.is_null());
        let mut any = false;
        for (index, field) in Phase::FIELDS.into_iter().enumerate() {
            let value = reader.value(field).filter(|v| !v.is_null());
            let (field, value) = match (field, value, alias) {
                ("access", Some(_), Some(_)) => {
                    reader.error("functions", "cannot be used with config.access");
                    (field, value)
                }
                ("access", None, Some(_)) => {
                    tracing::warn!(
                        plugin = self.name(),
                        "'config.functions' is deprecated in favour of 'config.access'"
                    );
                    ("functions", alias)
                }
                _ => (field, value),
            };
            let Some(value) = value else { continue };
            let Some(array) = value.as_array() else {
                reader.error(field, "expected an array");
                continue;
            };
            any |= !array.is_empty();
            for (i, source) in array.iter().enumerate() {
                let key = format!("{field}[{i}]");
                match source.as_str() {
                    Some("") => reader.error(&key, "length must be at least 1"),
                    Some(source) => match lua
                        .load(source)
                        .set_name(source)
                        .set_mode(ChunkMode::Text)
                        .into_function()
                    {
                        Ok(function) => chunks[index].push(function.dump(false)),
                        Err(mlua::Error::SyntaxError { message, .. }) => {
                            reader.error(&key, format!("error parsing {}: {message}", self.name()));
                        }
                        Err(error) => {
                            reader.error(&key, format!("error parsing {}: {error}", self.name()))
                        }
                    },
                    None => reader.error(&key, "expected a string"),
                }
            }
        }
        if !any {
            reader.error("", "at least one of these fields must be non-empty: 'config.certificate', 'config.rewrite', 'config.access', 'config.header_filter', 'config.body_filter', 'config.log'");
        }
        reader.finish()?;
        Ok(Arc::new(Serverless {
            program: Arc::new(vm::Program::new(settings, chunks)),
            name: self.name(),
        }))
    }
}

/// Check node settings before any revision is loaded.
pub fn validate_settings(settings: &LuaSettings) -> Result<(), String> {
    vm::validate_settings(settings)
}

struct Serverless {
    program: Arc<vm::Program>,
    name: &'static str,
}

impl Serverless {
    fn has(&self, phase: Phase) -> bool {
        !self.program.chunks[phase as usize].is_empty()
    }

    fn run(&self, invocation: pdk::Invocation<'_>) -> PdkResult<Flow> {
        if !self.has(invocation.phase) {
            return Ok(Flow::Continue);
        }
        vm::run(&self.program, invocation).map_err(|error| PdkError::Internal(error.to_string()))
    }
}

#[async_trait]
impl PluginInstance for Serverless {
    fn has_certificate(&self) -> bool {
        self.has(Phase::Certificate)
    }

    fn certificate(
        &self,
        server_name: Option<&str>,
        shared: &mut http::Extensions,
    ) -> PdkResult<()> {
        self.run(pdk::Invocation::certificate(server_name, shared))
            .map(|_| ())
    }

    fn has_rewrite(&self) -> bool {
        self.has(Phase::Rewrite)
    }

    fn needs_rewrite_body(&self) -> bool {
        self.has_rewrite()
    }

    async fn rewrite(&self, ctx: &mut HttpCtx) -> PdkResult<Flow> {
        self.run(pdk::Invocation::http(Phase::Rewrite, ctx))
    }

    fn needs_request_body(&self) -> bool {
        self.has(Phase::Access)
    }

    fn instrumented_phases(&self) -> kyorux_pdk::InstrumentedPhases {
        kyorux_pdk::InstrumentedPhases {
            access: self.has(Phase::Access),
            header_filter: self.has(Phase::HeaderFilter),
        }
    }

    async fn access(&self, ctx: &mut HttpCtx) -> PdkResult<Flow> {
        self.run(pdk::Invocation::http(Phase::Access, ctx))
    }

    fn needs_service_response_headers(&self) -> bool {
        self.has(Phase::HeaderFilter) || self.has(Phase::BodyFilter) || self.has(Phase::Log)
    }

    fn header_filter(&self, ctx: &mut HttpCtx) -> PdkResult<()> {
        if ctx
            .response
            .status
            .is_some_and(|status| status.is_informational())
        {
            return Ok(());
        }
        if let Flow::Exit(response) = self.run(pdk::Invocation::http(Phase::HeaderFilter, ctx))? {
            let request_id = ctx
                .shared
                .get::<Request>()
                .map_or("", |req| req.id.as_str());
            let (status, headers, body) = response.render(
                ctx.request
                    .headers
                    .get_all(http::header::ACCEPT)
                    .iter()
                    .filter_map(|v| v.to_str().ok()),
                request_id,
            );
            ctx.response.status = Some(status);
            for name in headers.keys() {
                ctx.response.headers.remove(name);
                for value in headers.get_all(name) {
                    ctx.response.headers.append(name.clone(), value.clone());
                }
            }
            ctx.response_body.replace(body);
        }
        if self.has(Phase::BodyFilter) {
            ctx.response_body.chunks();
        }
        Ok(())
    }

    fn needs_log_serialization(&self) -> bool {
        self.has(Phase::Log)
    }

    fn body_filter(&self, ctx: &mut HttpCtx, _: &[u8], end: bool) -> PdkResult<()> {
        let mut invocation = pdk::Invocation::http(Phase::BodyFilter, ctx);
        invocation.eof = end;
        self.run(invocation)?;
        Ok(())
    }

    fn log_mut(&self, ctx: &mut HttpCtx, log: &LogContext<'_>) {
        let mut invocation = pdk::Invocation::http(Phase::Log, ctx);
        invocation.log = Some(log);
        if let Err(error) = self.run(invocation) {
            tracing::error!(plugin = self.name, %error, "log phase failed");
        }
    }
}

#[cfg(test)]
mod tests;
