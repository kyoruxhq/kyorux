use crate::{
    changes::Rules,
    host::{Host, Needs},
};
use kyorux_plugin_check::component::{self, Phases, types::Info};
pub(crate) use kyorux_plugin_check::component::{
    BodyFilterResult, DeclaredRead, MAX_BODY_BYTES, MAX_CHANGES, MemoryBudget, consumers, counters,
    cpu_ticks, epoch, finish_phase, outbound_http, request, response, start_phase, start_setup,
    typed, types,
};
pub use kyorux_plugin_check::{LoadError, component::Limits};
use serde_json::Value;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, OnceLock, Weak},
};
use wasmtime::{
    Engine, Store,
    component::{Component, HasSelf, InstancePre, Linker},
};
#[cfg(test)]
mod tests;

type Digest = [u8; 32];

/// A validated plugin component and its load-time metadata.
pub struct Module {
    compiled: Arc<Compiled>,
    pub(crate) pre: InstancePre<Host>,
    pub(crate) async_pre: Option<InstancePre<Host>>,
    pub(crate) counter_import: bool,
    /// Whether a host call or declared read looks up gateway entities.
    pub(crate) entities: bool,
    state: bool,
    captures: bool,
    consumer: bool,
    info: Info,
    schema: Value,
    pub(crate) phases: Phases,
    pub(crate) reads: Vec<DeclaredRead>,
    pub(crate) rules: Rules,
    pub(crate) request_body: bool,
    pub(crate) response_headers: bool,
    pub(crate) entity_names: bool,
}

impl Module {
    /// Validate raw component bytes and run `describe` under the supplied limits.
    pub fn load(bytes: &[u8], limits: &Limits) -> Result<Self, LoadError> {
        kyorux_plugin_check::check_header(bytes)?;
        limits.validate()?;

        let runtime = Runtime::get()?;
        let compiled = runtime.compile(bytes)?;
        let pre = runtime
            .linker
            .instantiate_pre(&compiled.component)
            .map_err(|error| LoadError::wasmtime("invalid component import", error))?;

        let description = component::describe(&pre, new_store(&pre, limits), limits)?;
        let async_pre = if description.outbound_http {
            Some(
                runtime
                    .async_linker
                    .instantiate_pre(&compiled.component)
                    .map_err(|error| LoadError::wasmtime("invalid HTTP component import", error))?,
            )
        } else {
            None
        };

        Ok(Self {
            compiled,
            pre,
            async_pre,
            info: description.info,
            schema: description.schema,
            phases: description.phases,
            reads: description.reads,
            rules: Rules(description.rules),
            counter_import: description.counter_import,
            state: description.state_import,
            captures: description.capture_import,
            consumer: description.consumer_import,
            entities: description.entity_names || description.consumer_import,
            request_body: description.request_body,
            response_headers: description.response_headers,
            entity_names: description.entity_names,
        })
    }

    pub(crate) fn needs(&self) -> Needs {
        Needs {
            counters: self.counter_import,
            entities: self.entities,
            state: self.state,
            captures: self.captures,
            consumer: self.consumer,
        }
    }

    pub fn name(&self) -> &str {
        &self.info.name
    }

    pub fn version(&self) -> &str {
        &self.info.version
    }

    pub fn priority(&self) -> i32 {
        self.info.priority
    }

    pub fn schema(&self) -> &Value {
        &self.schema
    }

    pub fn sha256(&self) -> [u8; 32] {
        self.compiled.digest
    }
}

struct Compiled {
    component: Component,
    digest: Digest,
}

struct Runtime {
    engine: Engine,
    linker: Linker<Host>,
    async_linker: Linker<Host>,
    components: Mutex<HashMap<Digest, Weak<Compiled>>>,
}

impl Runtime {
    fn get() -> Result<&'static Self, LoadError> {
        static RUNTIME: OnceLock<Result<Runtime, LoadError>> = OnceLock::new();
        RUNTIME
            .get_or_init(Self::new)
            .as_ref()
            .map_err(Clone::clone)
    }

    fn new() -> Result<Self, LoadError> {
        let engine = component::engine()?;
        let mut linker = Linker::new(&engine);
        component::bindings::Plugin::add_to_linker::<_, HasSelf<_>>(&mut linker, |state| state)
            .map_err(|error| LoadError::wasmtime("could not define contract imports", error))?;
        let mut async_linker = linker.clone();
        async_linker.allow_shadowing(true);
        async_linker
            .instance("kyorux:plugin/http@0.1.0")
            .and_then(|mut http| {
                http.func_wrap_async("send", |store, (request,): (outbound_http::Request,)| {
                    Box::new(crate::host::send_http(store, request))
                })
            })
            .map_err(|error| LoadError::wasmtime("could not define async HTTP import", error))?;
        Ok(Self {
            engine,
            linker,
            async_linker,
            components: Mutex::default(),
        })
    }

    fn compile(&self, bytes: &[u8]) -> Result<Arc<Compiled>, LoadError> {
        let digest = openssl::sha::sha256(bytes);
        // Serialize compilation to bound peak compiler memory and avoid
        // compiling the same bytes simultaneously during a reload.
        let mut components = self.components.lock().expect("component cache lock");
        if let Some(compiled) = components.get(&digest).and_then(Weak::upgrade) {
            return Ok(compiled);
        }
        components.retain(|_, entry| entry.strong_count() > 0);

        let component = component::compile(&self.engine, bytes)?;
        let compiled = Arc::new(Compiled { component, digest });
        components.insert(digest, Arc::downgrade(&compiled));
        Ok(compiled)
    }
}
pub(crate) fn new_store(pre: &InstancePre<Host>, limits: &Limits) -> Store<Host> {
    component::limited_store(pre.engine(), limits, Host::new, |host| &mut host.memory)
}
