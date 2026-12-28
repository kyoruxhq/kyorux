use std::{
    collections::HashSet,
    sync::{Arc, Mutex, OnceLock},
};

use kyorux_pdk::{
    BuildSettings, ConfigError, Flow, HttpCtx, InstrumentedPhases, LogContext, LogTask, PdkError,
    PdkResult, PluginFactory, PluginInstance, PluginScope, PluginSupport,
    schema::descriptor::{field, runtime_config},
};
use serde_json::Value;

use crate::{
    diagnostics::Secrets,
    host::{Capabilities, Fields, Phase, finish_body_messages},
    module::{Limits, LoadError, MAX_BODY_BYTES, Module, types},
    pool::{Lease, Pool},
};

/// Run a validated component through the gateway's normal plugin dispatch.
pub struct WasmFactory {
    module: Arc<Module>,
    limits: Limits,
    name: &'static str,
    version: &'static str,
}

impl WasmFactory {
    pub fn new(module: Arc<Module>, limits: Limits) -> Self {
        Self {
            name: intern(module.name()),
            version: intern(module.version()),
            module,
            limits,
        }
    }
}

fn intern(value: &str) -> &'static str {
    static LABELS: OnceLock<Mutex<HashSet<&'static str>>> = OnceLock::new();
    let mut labels = LABELS
        .get_or_init(Mutex::default)
        .lock()
        .expect("Wasm metadata lock");
    if let Some(label) = labels.get(value) {
        return label;
    }
    let label = Box::leak(value.to_owned().into_boxed_str());
    labels.insert(label);
    label
}

impl PluginFactory for WasmFactory {
    fn name(&self) -> &'static str {
        self.name
    }

    fn version(&self) -> &'static str {
        self.version
    }

    fn priority(&self) -> i32 {
        self.module.priority()
    }

    fn no_consumer(&self) -> bool {
        field(self.module.schema(), "consumer")
            .is_some_and(|spec| spec.get("eq") == Some(&Value::Null))
    }

    fn build_for_revision(
        &self,
        config: &Value,
        _scope: PluginScope,
        plugin_id: &str,
        protocols: &[&str],
    ) -> Result<PluginSupport, Vec<ConfigError>> {
        let errors: Vec<_> = protocols
            .iter()
            .filter(|p| !matches!(**p, "http" | "https" | "grpc" | "grpcs"))
            .map(|p| {
                ConfigError::new(
                    "protocols",
                    format!("WebAssembly plugin does not support protocol {p:?}"),
                )
            })
            .collect();
        if !errors.is_empty() {
            return Err(errors);
        }
        self.build_config(config, plugin_id.to_owned())
            .map(PluginSupport::Native)
    }

    fn build(
        &self,
        config: &Value,
        _: PluginScope,
    ) -> Result<Arc<dyn PluginInstance>, Vec<ConfigError>> {
        self.build_config(
            config,
            if self.module.counter_import || self.module.needs().state {
                uuid::Uuid::new_v4().to_string()
            } else {
                String::new()
            },
        )
    }
}

impl WasmFactory {
    fn build_config(
        &self,
        config: &Value,
        id: String,
    ) -> Result<Arc<dyn PluginInstance>, Vec<ConfigError>> {
        self.limits
            .validate()
            .map_err(|error| vec![ConfigError::new("config", error.to_string())])?;
        let spec = field(self.module.schema(), "config").expect("validated config record");
        let config = runtime_config(config, spec)?;
        let json = config.to_string();
        if json.len() > MAX_BODY_BYTES {
            return Err(vec![ConfigError::new(
                "config",
                "configure JSON exceeds 1 MiB",
            )]);
        }
        let secrets = Secrets::collect(&config, spec);
        let capabilities = if self.module.async_pre.is_some()
            || self.module.counter_import
            || self.module.needs().state
        {
            let settings = BuildSettings::current();
            let http = self
                .module
                .async_pre
                .is_some()
                .then(|| crate::outbound::Outbound::new(&settings, self.limits.instances))
                .transpose()
                .map_err(|error| vec![ConfigError::new("config", error)])?;
            Some(Arc::new(Capabilities {
                namespace: id,
                plugin: self.name,
                counter_quota: settings.wasm_counter_entries,
                http,
            }))
        } else {
            None
        };
        Ok(Arc::new(Configured {
            pool: Pool::new(
                self.module.clone(),
                self.limits,
                json,
                secrets,
                capabilities,
            )?,
        }))
    }
}

struct Configured {
    pool: Arc<Pool>,
}

impl Configured {
    #[cold]
    fn failed(&self, phase: Phase, error: LoadError) -> PdkError {
        let detail = self.pool.secrets.message(&error.to_string());
        PdkError::WasmPhase(format!("{} failed: {detail}", phase.name()))
    }
}

#[async_trait::async_trait]
impl PluginInstance for Configured {
    fn instrumented_phases(&self) -> InstrumentedPhases {
        let phases = &self.pool.module.phases;
        InstrumentedPhases {
            access: phases.access,
            header_filter: phases.header_filter,
        }
    }

    fn may_suspend_access(&self) -> bool {
        self.pool.module.phases.access && self.pool.module.async_pre.is_some()
    }

    fn needs_request_body(&self) -> bool {
        let module = &self.pool.module;
        let phases = &module.phases;
        module.request_body && (phases.access || phases.header_filter || phases.body_filter)
    }

    fn request_body_limit(&self) -> Option<usize> {
        self.pool.module.request_body.then_some(MAX_BODY_BYTES)
    }

    fn needs_route_service_entities(&self) -> bool {
        self.pool.module.entity_names
    }

    fn needs_log_response_headers(&self) -> bool {
        let module = &self.pool.module;
        module.phases.log && module.response_headers
    }

    async fn access(&self, ctx: &mut HttpCtx) -> PdkResult<Flow> {
        let module = &self.pool.module;
        if !module.phases.access {
            return Ok(Flow::Continue);
        }
        let phase = Phase::Access;
        let error = |error| self.failed(phase, error);
        let mut lease = self.pool.try_checkout(phase);
        if !lease.as_ref().is_some_and(Lease::is_ready) {
            lease = self.pool.prepare(lease).await.map_err(error)?;
        }
        let mut lease = lease.ok_or(PdkError::WasmPoolExhausted)?;
        let guest = lease.guest().map_err(error)?;
        let (batch, flow, identity) = if module.async_pre.is_some() {
            guest.access_async(ctx, module, self.pool.limits).await
        } else {
            guest.access(ctx, module, self.pool.limits)
        }
        .map_err(error)?;
        let batch = module.rules.validate(batch, phase).map_err(error)?;
        let flow = match flow {
            types::Flow::Continue => {
                batch.apply(ctx, phase).map_err(error)?;
                identity.apply(ctx);
                Flow::Continue
            }
            types::Flow::Exit(response) => Flow::Exit(batch.exit(ctx, response).map_err(error)?),
        };
        lease.reuse();
        Ok(flow)
    }

    fn header_filter(&self, ctx: &mut HttpCtx) -> PdkResult<()> {
        if ctx.response.status.is_some_and(|status| {
            status.is_informational() && status != http::StatusCode::SWITCHING_PROTOCOLS
        }) {
            return Ok(());
        }
        let module = &self.pool.module;
        if module.phases.header_filter {
            let phase = Phase::HeaderFilter;
            let error = |error| self.failed(phase, error);
            let mut lease = self
                .pool
                .try_checkout(phase)
                .ok_or(PdkError::WasmPoolExhausted)?;
            let batch = lease
                .guest()
                .map_err(error)?
                .header_filter(ctx, self.pool.limits)
                .map_err(error)?;
            module
                .rules
                .validate(batch, phase)
                .map_err(error)?
                .apply(ctx, phase)
                .map_err(error)?;
            lease.reuse();
        }
        if module.phases.body_filter {
            ctx.response_body.chunks();
            ctx.retain_response_headers |= module.response_headers;
        }
        Ok(())
    }

    fn body_filter(&self, ctx: &mut HttpCtx, chunk: &[u8], eof: bool) -> PdkResult<()> {
        let module = &self.pool.module;
        if !module.phases.body_filter {
            return Ok(());
        }
        let phase = Phase::BodyFilter;
        if chunk.len() > MAX_BODY_BYTES {
            return Err(self.failed(phase, LoadError::new("input chunk exceeds 1 MiB")));
        }
        let error = |error| self.failed(phase, error);
        let mut lease = self
            .pool
            .try_checkout(phase)
            .ok_or(PdkError::WasmPoolExhausted)?;
        let (batch, chunk) = lease
            .guest()
            .map_err(error)?
            .body_filter(ctx, self.pool.limits, chunk, eof)
            .map_err(error)?;
        module.rules.validate(batch, phase).map_err(error)?;
        if let Some(chunk) = chunk {
            if chunk.len() > MAX_BODY_BYTES {
                return Err(error(LoadError::new("replacement chunk exceeds 1 MiB")));
            }
            ctx.response_body.set_chunk(chunk);
        }
        lease.reuse();
        Ok(())
    }

    fn log_task(&self, ctx: &mut HttpCtx, log: &LogContext<'_>) -> Option<LogTask> {
        let module = &self.pool.module;
        if module.phases.body_filter {
            finish_body_messages(ctx, module.name());
        }
        if !module.phases.log {
            return None;
        }
        let Some(mut lease) = self.pool.try_checkout(Phase::Log) else {
            kyorux_pdk::record_skipped_wasm_log();
            return None;
        };
        let fields = Fields::for_log(
            ctx,
            log.status,
            module.response_headers,
            module.needs(),
            self.pool.capabilities.as_deref(),
        );
        let info = types::LogInfo {
            status: log.status.map_or(0, |status| status.as_u16()),
            elapsed_ms: log.request_time.as_millis().min(u128::from(u64::MAX)) as u64,
        };
        let limits = self.pool.limits;
        let module = module.clone();
        let secrets = self.pool.secrets.clone();
        Some(Box::new(move || {
            match lease
                .guest()
                .and_then(|guest| guest.log(fields, info, limits))
            {
                Ok(()) => lease.reuse(),
                Err(error) => {
                    let error = secrets.message(&error.to_string());
                    tracing::error!(plugin = module.name(), %error, "Wasm log failed");
                }
            }
        }))
    }
}
