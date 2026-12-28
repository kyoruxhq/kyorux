use std::{
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};

use kyorux_pdk::{ConfigError, HttpCtx};
use tokio::sync::Notify;
use wasmtime::{Store, component::TypedFunc};

use crate::{
    diagnostics::Secrets,
    host::{Capabilities, Fields, Host, Identity, Invocation, Needs, Phase},
    module::{
        BodyFilterResult, Limits, LoadError, Module, finish_phase, new_store, start_phase,
        start_setup, typed, types,
    },
};
use types::{Batch, LogInfo, Outcome, Snapshot};

const ACCESS_WAIT: Duration = Duration::from_millis(10);

pub(crate) struct Guest {
    store: Store<Host>,
    access: Option<Access>,
    header_filter: Option<TypedFunc<(), (Result<Batch, String>,)>>,
    body_filter: Option<BodyFilter>,
    log: Option<TypedFunc<(LogInfo,), ()>>,
    asynchronous: bool,
    needs: Needs,
}

struct Access {
    call: TypedFunc<(Snapshot,), (u64,)>,
    outcome: TypedFunc<(), (Option<Outcome>,)>,
    last_id: u64,
}

pub(crate) type Decision = (Batch, types::Flow, Identity);

impl Access {
    // Any error discards the instance, so its next outcome cannot be used.
    fn new_outcome(&mut self, word: u64) -> Result<u64, LoadError> {
        let id = word & !OUTCOME;
        if id <= self.last_id {
            return Err(LoadError::new("access returned an earlier outcome ID"));
        }
        self.last_id = id;
        Ok(id)
    }
}

/// The static rules that the word selects, without explicit changes.
fn selected(word: u64) -> Batch {
    Batch {
        mask: word,
        changes: Vec::new(),
    }
}

#[cold]
fn decode(
    id: u64,
    result: wasmtime::Result<(Option<Outcome>,)>,
) -> Result<(Batch, types::Flow), LoadError> {
    let (outcome,) = finish_phase("access-outcome", result)?;
    let outcome = outcome
        .filter(|outcome| outcome.id == id)
        .ok_or_else(|| LoadError::new("access-outcome did not return the announced outcome"))?;
    let (batch, flow) = outcome.result.map_err(LoadError::new)?;
    if matches!(flow, types::Flow::Continue) && batch.changes.is_empty() {
        return Err(LoadError::new("access-outcome returned nothing to add"));
    }
    Ok((batch, flow))
}

/// Set when the rest of the word is an outcome ID instead of a rule mask.
const OUTCOME: u64 = 1 << 63;

type BodyFilter = TypedFunc<(&'static [u8], bool), (BodyFilterResult,)>;

impl Guest {
    fn new(
        module: &Module,
        limits: Limits,
        json: &str,
        secrets: &Arc<Secrets>,
        capabilities: Option<Arc<Capabilities>>,
    ) -> Result<Self, Vec<ConfigError>> {
        let config_error = |error: LoadError| {
            let message = secrets.config_message(&error.to_string());
            vec![ConfigError::new("config", message)]
        };
        let asynchronous = module.async_pre.is_some();
        let pre = module.async_pre.as_ref().unwrap_or(&module.pre);
        let mut store = new_store(pre, &limits);
        store.data_mut().capabilities = capabilities;
        store.data_mut().plugin = module.name().into();
        store.data_mut().secrets = Some(secrets.clone());
        start_setup(&mut store, &limits);
        let instance = finish_phase(
            "instantiation",
            if asynchronous {
                ready(pre.instantiate_async(&mut store))
            } else {
                pre.instantiate(&mut store)
            },
        )
        .map_err(config_error)?;
        let configure = typed::<(&str,), (Result<(), Vec<types::ConfigError>>,)>(
            &instance,
            &mut store,
            "configure",
        )
        .map_err(config_error)?;
        start_setup(&mut store, &limits);
        let configured = finish_phase(
            "configure",
            if asynchronous {
                ready(configure.call_async(&mut store, (json,)))
            } else {
                configure.call(&mut store, (json,))
            },
        )
        .map_err(config_error);
        store.data_mut().finish_messages();
        let (configured,) = configured?;
        configured.map_err(|errors| {
            if errors.is_empty() {
                return vec![ConfigError::new("config", secrets.generic_config_error())];
            }
            errors
                .into_iter()
                .take(crate::module::MAX_CHANGES)
                .map(|error| {
                    let path = secrets.scrub(&error.path).unwrap_or_default();
                    let path = if path.is_empty() || path == "config" {
                        "config".to_owned()
                    } else if path.starts_with("config.") || path.starts_with("config[") {
                        path
                    } else {
                        format!("config.{path}")
                    };
                    let message = secrets.config_message(&error.message);
                    ConfigError::new(path, message)
                })
                .collect()
        })?;

        let phases = &module.phases;
        Ok(Self {
            access: phases
                .access
                .then(|| {
                    Ok(Access {
                        call: typed(&instance, &mut store, "access")?,
                        outcome: typed(&instance, &mut store, "access-outcome")?,
                        last_id: 0,
                    })
                })
                .transpose()
                .map_err(config_error)?,
            header_filter: phases
                .header_filter
                .then(|| typed(&instance, &mut store, "header-filter"))
                .transpose()
                .map_err(config_error)?,
            body_filter: phases
                .body_filter
                .then(|| typed(&instance, &mut store, "body-filter"))
                .transpose()
                .map_err(config_error)?,
            log: phases
                .log
                .then(|| typed(&instance, &mut store, "log"))
                .transpose()
                .map_err(config_error)?,
            store,
            asynchronous,
            needs: module.needs(),
        })
    }

    /// Boxed so that its state adds nothing to the path of other plugins.
    #[inline(never)]
    pub(crate) fn access_async<'a>(
        &'a mut self,
        ctx: &'a mut HttpCtx,
        module: &'a Module,
        limits: Limits,
    ) -> Pin<Box<dyn Future<Output = Result<Decision, LoadError>> + Send + 'a>> {
        Box::pin(async move {
            let access = self.access.as_mut().expect("validated access export");
            let mut invocation = Invocation::new(&mut self.store, ctx, Phase::Access, self.needs);
            let snapshot = invocation.snapshot(module, limits)?;
            start_phase(invocation.store, &limits);
            invocation.store.data_mut().start_cpu(limits.cpu);
            let result = access
                .call
                .call_async(&mut *invocation.store, (snapshot,))
                .await;
            let (word,) = finish_phase("access", result)?;
            if word & OUTCOME == 0 {
                return Ok((selected(word), types::Flow::Continue, invocation.identity()));
            }
            let id = access.new_outcome(word)?;
            let outcome = access.outcome.call_async(&mut *invocation.store, ()).await;
            let (batch, flow) = decode(id, outcome)?;
            Ok((batch, flow, invocation.identity()))
        })
    }

    pub(crate) fn access(
        &mut self,
        ctx: &mut HttpCtx,
        module: &Module,
        limits: Limits,
    ) -> Result<Decision, LoadError> {
        let access = self.access.as_mut().expect("validated access export");
        let mut invocation = Invocation::new(&mut self.store, ctx, Phase::Access, self.needs);
        let snapshot = invocation.snapshot(module, limits)?;
        start_phase(invocation.store, &limits);
        let result = access.call.call(&mut *invocation.store, (snapshot,));
        let (word,) = finish_phase("access", result)?;
        if word & OUTCOME == 0 {
            return Ok((selected(word), types::Flow::Continue, invocation.identity()));
        }
        let id = access.new_outcome(word)?;
        let outcome = access.outcome.call(&mut *invocation.store, ());
        let (batch, flow) = decode(id, outcome)?;
        Ok((batch, flow, invocation.identity()))
    }

    pub(crate) fn header_filter(
        &mut self,
        ctx: &mut HttpCtx,
        limits: Limits,
    ) -> Result<Batch, LoadError> {
        let filter = self.header_filter.expect("validated header-filter export");
        let asynchronous = self.asynchronous;
        self.invoke(ctx, Phase::HeaderFilter, true, |store| {
            start_phase(store, &limits);
            if asynchronous {
                ready(filter.call_async(store, ()))
            } else {
                filter.call(store, ())
            }
        })
    }

    pub(crate) fn body_filter(
        &mut self,
        ctx: &mut HttpCtx,
        limits: Limits,
        chunk: &[u8],
        eof: bool,
    ) -> Result<(Batch, Option<Vec<u8>>), LoadError> {
        let filter = self.body_filter.expect("validated body-filter export");
        let asynchronous = self.asynchronous;
        self.invoke(ctx, Phase::BodyFilter, eof, |store| {
            start_phase(store, &limits);
            if asynchronous {
                ready(filter.call_async(store, (chunk, eof)))
            } else {
                filter.call(store, (chunk, eof))
            }
        })
    }

    fn invoke<T>(
        &mut self,
        ctx: &mut HttpCtx,
        phase: Phase,
        eof: bool,
        call: impl FnOnce(&mut Store<Host>) -> wasmtime::Result<(Result<T, String>,)>,
    ) -> Result<T, LoadError> {
        let mut invocation = Invocation::new(&mut self.store, ctx, phase, self.needs);
        let (result,) = finish_phase(phase.name(), call(invocation.store))?;
        invocation.more_chunks = !eof && result.is_ok();
        result.map_err(LoadError::new)
    }

    pub(crate) fn log(
        &mut self,
        fields: Fields,
        info: LogInfo,
        limits: Limits,
    ) -> Result<(), LoadError> {
        let log = self.log.expect("validated log export");
        Host::logging(&mut self.store, fields, |store| {
            start_phase(store, &limits);
            finish_phase(
                Phase::Log.name(),
                if self.asynchronous {
                    ready(log.call_async(store, (info,)))
                } else {
                    log.call(store, (info,))
                },
            )
        })
    }
}

// Only access is allowed to suspend. Configure, filters and log may use the
// async-linked instance, but their host calls must complete immediately.
fn ready<T>(future: impl std::future::Future<Output = wasmtime::Result<T>>) -> wasmtime::Result<T> {
    use std::{
        pin::pin,
        task::{Context, Poll, Waker},
    };
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(result) => result,
        Poll::Pending => Err(wasmtime::format_err!(
            "unexpected suspension outside access"
        )),
    }
}

#[derive(Default)]
struct State {
    // Move only a pointer between the pool and each phase's lease.
    #[allow(clippy::vec_box)]
    idle: Vec<Box<Guest>>,
    active: usize,
    waiting: usize,
}

pub(crate) struct Pool {
    pub(crate) module: Arc<Module>,
    pub(crate) limits: Limits,
    json: String,
    pub(crate) secrets: Arc<Secrets>,
    pub(crate) capabilities: Option<Arc<Capabilities>>,
    requests: Mutex<State>,
    logs: Mutex<State>,
    available: Notify,
    comparison: Option<(String, std::sync::Once)>,
}

impl Pool {
    pub(crate) fn new(
        module: Arc<Module>,
        limits: Limits,
        json: String,
        secrets: Secrets,
        capabilities: Option<Arc<Capabilities>>,
    ) -> Result<Arc<Self>, Vec<ConfigError>> {
        let secrets = Arc::new(secrets);
        let first = Box::new(Guest::new(
            &module,
            limits,
            &json,
            &secrets,
            capabilities.clone(),
        )?);
        let mut requests = State::default();
        let mut logs = State::default();
        let phases = &module.phases;
        if phases.log && !(phases.access || phases.header_filter || phases.body_filter) {
            logs.idle.push(first);
        } else {
            requests.idle.push(first);
        }
        Ok(Arc::new(Self {
            module,
            limits,
            json,
            secrets,
            capabilities,
            requests: Mutex::new(requests),
            logs: Mutex::new(logs),
            available: Notify::new(),
            comparison: std::env::var("KYORUX_COMPARE_RUN")
                .ok()
                .filter(|id| id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()))
                .map(|id| (id, std::sync::Once::new())),
        }))
    }

    fn log_cap(&self) -> usize {
        (self.limits.instances / 4).max(1)
    }

    fn state(&self, phase: Phase) -> &Mutex<State> {
        match phase {
            Phase::Log => &self.logs,
            _ => &self.requests,
        }
    }

    pub(crate) fn try_checkout(self: &Arc<Self>, phase: Phase) -> Option<Lease> {
        let cap = match phase {
            Phase::HeaderFilter | Phase::BodyFilter => self.limits.instances.saturating_mul(2),
            Phase::Access => self.limits.instances,
            Phase::Log => self.log_cap(),
        };
        let mut state = self.state(phase).lock().expect("Wasm pool lock");
        if state.active >= cap {
            return None;
        }
        state.active += 1;
        Some(Lease {
            pool: self.clone(),
            phase,
            guest: state.idle.pop(),
            reusable: true,
        })
    }

    /// Wait for a slot if there is no lease yet, and configure its instance.
    #[cold]
    pub(crate) fn prepare(
        self: &Arc<Self>,
        lease: Option<Lease>,
    ) -> Pin<Box<dyn Future<Output = Result<Option<Lease>, LoadError>> + Send + '_>> {
        Box::pin(self.prepare_lease(lease))
    }

    #[cfg(test)]
    async fn access(self: &Arc<Self>) -> Result<Option<Lease>, LoadError> {
        self.prepare(self.try_checkout(Phase::Access)).await
    }

    async fn prepare_lease(
        self: &Arc<Self>,
        lease: Option<Lease>,
    ) -> Result<Option<Lease>, LoadError> {
        let lease = match lease {
            Some(lease) => Some(lease),
            None => self.checkout_access().await,
        };
        let Some(mut lease) = lease else {
            return Ok(None);
        };
        if lease.guest.is_none() {
            lease = tokio::task::spawn_blocking(move || {
                lease.initialize()?;
                Ok::<_, LoadError>(lease)
            })
            .await
            .map_err(|error| LoadError::new(format!("instance setup task failed: {error}")))??;
        }
        Ok(Some(lease))
    }

    async fn checkout_access(self: &Arc<Self>) -> Option<Lease> {
        if let Some(lease) = self.try_checkout(Phase::Access) {
            return Some(lease);
        }
        let _waiting = Waiting::new(self);
        tokio::time::timeout(ACCESS_WAIT, async {
            loop {
                let mut ready = std::pin::pin!(self.available.notified());
                // Register before rechecking so a release cannot be lost.
                ready.as_mut().enable();
                if let Some(lease) = self.try_checkout(Phase::Access) {
                    return lease;
                }
                ready.await;
            }
        })
        .await
        .ok()
    }
}

/// Counted under the pool lock, so a lease that sees nobody waiting does not
/// have to notify. A waiter counts itself before it looks for a free slot.
struct Waiting<'a>(&'a Pool);

impl<'a> Waiting<'a> {
    fn new(pool: &'a Pool) -> Self {
        pool.requests.lock().expect("Wasm pool lock").waiting += 1;
        Self(pool)
    }
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.0.requests.lock().expect("Wasm pool lock").waiting -= 1;
    }
}

pub(crate) struct Lease {
    pool: Arc<Pool>,
    phase: Phase,
    guest: Option<Box<Guest>>,
    reusable: bool,
}

impl Lease {
    pub(crate) fn is_ready(&self) -> bool {
        self.guest.is_some()
    }

    pub(crate) fn guest(&mut self) -> Result<&mut Guest, LoadError> {
        self.reusable = false;
        if self.guest.is_none() {
            debug_assert!(self.phase != Phase::Access);
            self.initialize()?;
        }
        Ok(self.guest.as_mut().expect("checked out Wasm instance"))
    }

    fn initialize(&mut self) -> Result<(), LoadError> {
        let guest = Guest::new(
            &self.pool.module,
            self.pool.limits,
            &self.pool.json,
            &self.pool.secrets,
            self.pool.capabilities.clone(),
        )
        .map_err(|errors| {
            LoadError::new(format!(
                "instance configure failed: {}",
                errors
                    .first()
                    .map_or("unknown error", |error| error.message.as_str()),
            ))
        })?;
        self.guest = Some(Box::new(guest));
        Ok(())
    }

    pub(crate) fn reuse(&mut self) {
        // Only completed guest phases reach reuse. Loading, configure and
        // checkout cannot supply the comparator's execution proof.
        if let Some((id, once)) = &self.pool.comparison {
            once.call_once(|| {
                use std::io::Write;
                let _ = writeln!(
                    std::io::stderr(),
                    "wasm-executed {id} {}",
                    self.pool.module.name()
                );
            });
        }
        self.reusable = true;
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        let slots = self.pool.state(self.phase);
        let log = self.phase == Phase::Log;
        let idle_cap = if log {
            self.pool.log_cap()
        } else {
            self.pool.limits.instances
        };
        let mut state = slots.lock().expect("Wasm pool lock");
        if self.reusable && state.idle.len() < idle_cap {
            if let Some(guest) = self.guest.take() {
                state.idle.push(guest);
            }
        } else if let Some(guest) = self.guest.take() {
            // Keep the reservation until the excess or failed store is gone.
            drop(state);
            drop(guest);
            state = slots.lock().expect("Wasm pool lock");
        }
        state.active -= 1;
        let waiting = state.waiting != 0;
        drop(state);
        if waiting {
            self.pool.available.notify_one();
        }
    }
}

#[cfg(test)]
#[tokio::test]
async fn filters_can_use_one_overflow_slot() {
    use crate::test_support;
    let limits = Limits {
        instances: 1,
        ..Limits::default()
    };
    let bytes = test_support::component(&test_support::guests().phases);
    let module = Arc::new(Module::load(&bytes, &limits).unwrap());
    let pool = Pool::new(
        module,
        limits,
        r#"{"key":"test"}"#.into(),
        Secrets::default(),
        None,
    )
    .unwrap();
    let mut first = pool.access().await.unwrap().unwrap();
    first.guest().unwrap();
    let mut second = pool.try_checkout(Phase::HeaderFilter).unwrap();
    second.guest().unwrap();
    assert!(pool.try_checkout(Phase::BodyFilter).is_none());
    let log = pool.try_checkout(Phase::Log).unwrap();
    assert!(pool.try_checkout(Phase::Log).is_none());
    assert!(pool.access().await.unwrap().is_none());
    drop(log);
    drop(second);
    assert!(pool.try_checkout(Phase::HeaderFilter).is_some());
}

#[cfg(test)]
#[test]
fn replacing_a_discarded_guest_yields_the_access_worker() {
    use std::{
        future::Future,
        pin::pin,
        task::{Context, Waker},
    };

    let runtime = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .enable_time()
        .build()
        .unwrap();
    runtime.block_on(async {
        let limits = Limits {
            instances: 1,
            ..Limits::default()
        };
        let bytes = crate::test_support::component(&crate::test_support::guests().phases);
        let module = Arc::new(Module::load(&bytes, &limits).unwrap());
        let pool = Pool::new(
            module,
            limits,
            r#"{"key":"test"}"#.into(),
            Secrets::default(),
            None,
        )
        .unwrap();
        let mut first = pool.access().await.unwrap().unwrap();
        first.guest().unwrap();
        drop(first);

        let (release, blocked) = std::sync::mpsc::channel();
        let worker = tokio::task::spawn_blocking(move || blocked.recv());
        let mut replacement = pin!(async {
            let mut lease = pool.access().await.unwrap().unwrap();
            lease.guest().unwrap();
        });
        let poll = replacement
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()));
        release.send(()).unwrap();
        worker.await.unwrap().unwrap();
        assert!(poll.is_pending());
        replacement.await;
    });
}

#[cfg(test)]
#[test]
fn log_capacity_is_a_quarter_of_access_capacity() {
    let limits = Limits {
        instances: 9,
        ..Limits::default()
    };
    let bytes = crate::test_support::component(&crate::test_support::guests().phases);
    let module = Arc::new(Module::load(&bytes, &limits).unwrap());
    let pool = Pool::new(
        module,
        limits,
        r#"{"key":"test"}"#.into(),
        Secrets::default(),
        None,
    )
    .unwrap();
    let _logs: Vec<_> = (0..2)
        .map(|_| pool.try_checkout(Phase::Log).unwrap())
        .collect();
    assert!(pool.try_checkout(Phase::Log).is_none());
    let _access: Vec<_> = (0..9)
        .map(|_| pool.try_checkout(Phase::Access).unwrap())
        .collect();
    assert!(pool.try_checkout(Phase::Access).is_none());
}
