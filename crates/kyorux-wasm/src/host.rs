use std::{sync::Arc, time::Duration};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use kyorux_pdk::{EntityStore, HttpCtx, RequestInfo, ResponseHead, RouteRef};
use wasmtime::{Result, Store, format_err};

use crate::diagnostics::Secrets;
use crate::{
    module::{
        DeclaredRead, Limits, LoadError, MAX_BODY_BYTES, MemoryBudget, Module, consumers, counters,
        cpu_ticks, epoch, outbound_http, request, response, types,
    },
    outbound::Outbound,
};
use kyorux_plugin_check::component::runtime;
use std::collections::HashMap;
use types::{Read, Snapshot};

pub(crate) use kyorux_plugin_check::Phase;

pub(crate) struct Host {
    pub(crate) memory: MemoryBudget,
    current: Option<Fields>,
    pub(crate) capabilities: Option<Arc<Capabilities>>,
    remaining_ticks: u64,
    cpu_start: u64,
    http_calls: usize,
    pub(crate) plugin: String,
    pub(crate) secrets: Option<Arc<Secrets>>,
    messages: MessageBudget,
}

impl Host {
    pub(crate) fn new(memory: MemoryBudget) -> Self {
        Self {
            memory,
            current: None,
            capabilities: None,
            remaining_ticks: 0,
            cpu_start: 0,
            http_calls: 0,
            plugin: String::new(),
            secrets: None,
            messages: MessageBudget::default(),
        }
    }

    pub(crate) fn start_cpu(&mut self, cpu: Duration) {
        self.remaining_ticks = cpu_ticks(cpu);
        self.cpu_start = epoch();
        self.http_calls = 0;
    }

    fn fields(&self) -> Result<&Fields> {
        self.current.as_ref().ok_or_else(|| {
            format_err!("request and response imports are unavailable outside request phases")
        })
    }

    fn response(&self) -> Result<&ResponseHead> {
        self.fields()?
            .response
            .as_ref()
            .ok_or_else(|| format_err!("response reads are unavailable in access"))
    }

    pub(crate) fn snapshot(&self, reads: &[DeclaredRead], limit: usize) -> Result<Snapshot> {
        let fields = self.fields()?;
        let mut builder = SnapshotBuilder::new(limit);
        for read in reads {
            match read {
                DeclaredRead::Header(name) => {
                    builder.push(fields.request.headers.get(name).map(HeaderValue::as_bytes))?;
                }
                DeclaredRead::Field(read) => fields.snapshot(read, &mut builder)?,
            }
        }
        Ok(builder.finish())
    }

    pub(crate) fn logging<R>(
        store: &mut Store<Self>,
        fields: Fields,
        call: impl FnOnce(&mut Store<Self>) -> R,
    ) -> R {
        store.data_mut().current = Some(fields);
        let result = call(store);
        store.data_mut().finish_messages();
        store.data_mut().current = None;
        result
    }
}

pub(crate) struct Capabilities {
    pub(crate) namespace: String,
    pub(crate) plugin: &'static str,
    pub(crate) counter_quota: usize,
    pub(crate) http: Option<Outbound>,
}

#[derive(Default)]
pub(crate) struct Identity {
    consumer: Option<Box<kyorux_pdk::Consumer>>,
    clear: bool,
}

impl Identity {
    pub(crate) fn apply(self, ctx: &mut HttpCtx) {
        if let Some(consumer) = self.consumer {
            kyorux_plugins::auth::set_external_consumer(ctx, *consumer);
        } else if self.clear {
            kyorux_plugins::auth::clear_identity_headers(ctx);
        }
    }
}

/// What the plugin can reach through its imports and declared reads.
#[derive(Clone, Copy, Default)]
pub(crate) struct Needs {
    pub(crate) counters: bool,
    pub(crate) entities: bool,
    pub(crate) state: bool,
    pub(crate) captures: bool,
    pub(crate) consumer: bool,
}

#[derive(Clone, Default)]
struct RequestStates(HashMap<String, Vec<u8>>);

// A streaming filter can use a different instance for every chunk.
#[derive(Clone, Default)]
struct BodyMessages(HashMap<String, MessageBudget>);

#[derive(Clone, Default)]
struct MessageBudget {
    visible: u8,
    extra_error: bool,
    dropped: u64,
}

impl MessageBudget {
    fn allow(&mut self, error: bool) -> bool {
        if self.visible < 16 {
            self.visible += 1;
            return true;
        }
        if error && !self.extra_error {
            self.extra_error = true;
            return true;
        }
        self.dropped += 1;
        false
    }
}

pub(crate) fn finish_body_messages(ctx: &mut HttpCtx, plugin: &str) {
    if let Some(count) = ctx
        .shared
        .get_mut::<BodyMessages>()
        .and_then(|counts| counts.0.remove(plugin))
        .filter(|budget| budget.dropped > 0)
    {
        dropped_messages(
            plugin,
            &ctx.request_id.simple().to_string(),
            Phase::BodyFilter.name(),
            count.dropped,
        );
    }
}

pub(crate) struct Fields {
    state: Option<Vec<u8>>,
    captures: Option<Box<[(String, String)]>>,
    consumer: Option<Box<kyorux_pdk::Consumer>>,
    port: u16,
    version: http::Version,
    phase: Phase,
    counters: Option<Arc<kyorux_pdk::WasmCounters>>,
    identity: Identity,
    request: RequestInfo,
    body: Option<Bytes>,
    response: Option<ResponseHead>,
    route: Option<RouteRef>,
    entities: Option<Arc<dyn EntityStore>>,
    request_id: uuid::Uuid,
}

impl Fields {
    pub(crate) fn for_log(
        ctx: &HttpCtx,
        status: Option<StatusCode>,
        headers: bool,
        needs: Needs,
        caps: Option<&Capabilities>,
    ) -> Self {
        Self {
            state: needs.state.then(|| {
                ctx.shared
                    .get::<RequestStates>()
                    .and_then(|map| map.0.get(&caps.unwrap().namespace))
                    .cloned()
                    .unwrap_or_default()
            }),
            captures: needs
                .captures
                .then(|| ctx.uri_captures.clone().into_iter().collect()),
            consumer: ctx
                .client
                .consumer()
                .filter(|_| needs.consumer)
                .cloned()
                .map(Box::new),
            port: ctx.listener_port,
            version: ctx.http_version,
            phase: Phase::Log,
            counters: needs.counters.then(|| ctx.wasm_counters()),
            identity: Identity::default(),
            request: ctx.request.clone(),
            body: ctx.upstream.buffered_body().cloned(),
            response: Some(ResponseHead {
                status,
                headers: if headers {
                    ctx.response.headers.clone()
                } else {
                    HeaderMap::new()
                },
            }),
            route: ctx.route.clone(),
            entities: needs.entities.then(|| ctx.entity_store()),
            request_id: ctx.request_id,
        }
    }

    fn take(ctx: &mut HttpCtx, phase: Phase, needs: Needs) -> Self {
        let request = RequestInfo {
            method: Method::GET,
            scheme: String::new(),
            host: String::new(),
            path: String::new(),
            raw_query: None,
            headers: HeaderMap::new(),
            client_ip: ctx.request.client_ip,
        };
        Self {
            phase,
            state: None,
            captures: needs
                .captures
                .then(|| ctx.uri_captures.clone().into_iter().collect()),
            consumer: ctx
                .client
                .consumer()
                .filter(|_| needs.consumer)
                .cloned()
                .map(Box::new),
            port: ctx.listener_port,
            version: ctx.http_version,
            counters: needs.counters.then(|| ctx.wasm_counters()),
            identity: Identity::default(),
            request: std::mem::replace(&mut ctx.request, request),
            body: ctx.upstream.take_buffered_body(),
            response: (phase != Phase::Access).then(|| std::mem::take(&mut ctx.response)),
            route: ctx.route.take(),
            entities: needs.entities.then(|| ctx.entity_store()),
            request_id: ctx.request_id,
        }
    }

    fn restore(self, ctx: &mut HttpCtx) {
        ctx.request = self.request;
        ctx.upstream.restore_buffered_body(self.body);
        ctx.route = self.route;
        if let Some(response) = self.response {
            ctx.response = response;
        }
    }

    fn path(&self) -> Result<std::borrow::Cow<'_, str>> {
        kyorux_router::normalize_path(&self.request.path)
            .ok_or_else(|| format_err!("invalid request path"))
    }

    fn body(&self) -> Result<Option<&[u8]>> {
        let body = self.body.as_deref();
        if body.is_some_and(|body| body.len() > MAX_BODY_BYTES) {
            return Err(format_err!("request body exceeds 1 MiB"));
        }
        Ok(body)
    }

    fn entities(&self) -> Result<&dyn EntityStore> {
        self.entities
            .as_deref()
            .ok_or_else(|| format_err!("the plugin does not import entity lookups"))
    }

    fn entity_name(
        &self,
        entity: &str,
        id: Option<&str>,
    ) -> Result<Option<Arc<serde_json::Value>>> {
        let entities = self.entities()?;
        Ok(id.and_then(|id| entities.select(entity, id)))
    }

    fn snapshot(&self, read: &Read, builder: &mut SnapshotBuilder) -> Result<()> {
        let request = &self.request;
        let route = self.route.as_ref();
        let route_id = route.map(|route| route.route_id.as_str());
        let service_id = route.and_then(|route| route.service_id.as_deref());
        let text = match read {
            Read::Header(_) => unreachable!("header reads are prevalidated"),
            Read::Method => Some(request.method.as_str()),
            Read::Path => return builder.push(Some(self.path()?.as_bytes())),
            Read::RawPath => Some(request.path.as_str()),
            Read::ClientIp => return builder.push(Some(request.client_ip.to_string().as_bytes())),
            Read::Body => return builder.push(self.body()?),
            Read::Query => request.raw_query.as_deref(),
            Read::Scheme => Some(request.scheme.as_str()),
            Read::Host => Some(request.host.as_str()),
            Read::RouteId => route_id,
            Read::ServiceId => service_id,
            Read::RouteName | Read::ServiceName => {
                let entity = if matches!(read, Read::RouteName) {
                    self.entity_name("routes", route_id)?
                } else {
                    self.entity_name("services", service_id)?
                };
                return builder.push(entity.as_deref().and_then(name).map(str::as_bytes));
            }
            Read::RequestId => {
                return builder.push(Some(
                    self.request_id
                        .simple()
                        .encode_lower(&mut uuid::Uuid::encode_buffer())
                        .as_bytes(),
                ));
            }
        };
        builder.push(text.map(str::as_bytes))
    }
}

fn name(entity: &serde_json::Value) -> Option<&str> {
    entity.get("name")?.as_str()
}

/// Owns the temporarily transferred context until the guest call unwinds or returns.
pub(crate) struct Invocation<'a> {
    pub(crate) store: &'a mut Store<Host>,
    ctx: &'a mut HttpCtx,
    pub(crate) more_chunks: bool,
}

impl<'a> Invocation<'a> {
    pub(crate) fn new(
        store: &'a mut Store<Host>,
        ctx: &'a mut HttpCtx,
        phase: Phase,
        needs: Needs,
    ) -> Self {
        let mut fields = Fields::take(ctx, phase, needs);
        if needs.state {
            let key = &store
                .data()
                .capabilities
                .as_ref()
                .expect("state namespace")
                .namespace;
            fields.state = Some(
                ctx.shared
                    .get_mut::<RequestStates>()
                    .and_then(|map| map.0.remove(key))
                    .unwrap_or_default(),
            );
        }
        if phase == Phase::BodyFilter {
            let host = store.data_mut();
            host.messages = ctx
                .shared
                .get_mut::<BodyMessages>()
                .and_then(|counts| counts.0.remove(&host.plugin))
                .unwrap_or_default();
        }
        store.data_mut().current = Some(fields);
        Self {
            store,
            ctx,
            more_chunks: false,
        }
    }

    pub(crate) fn snapshot(&self, module: &Module, limits: Limits) -> Result<Snapshot, LoadError> {
        self.store
            .data()
            .snapshot(&module.reads, limits.memory)
            .map_err(|error| LoadError::wasmtime("access", error))
    }

    pub(crate) fn identity(&mut self) -> Identity {
        std::mem::take(
            &mut self
                .store
                .data_mut()
                .current
                .as_mut()
                .expect("active invocation")
                .identity,
        )
    }
}

impl Drop for Invocation<'_> {
    fn drop(&mut self) {
        let host = self.store.data_mut();
        if self.more_chunks && host.messages.visible > 0 {
            self.ctx
                .shared
                .get_or_insert_default::<BodyMessages>()
                .0
                .insert(host.plugin.clone(), std::mem::take(&mut host.messages));
        } else {
            host.finish_messages();
        }
        let mut fields = host.current.take().expect("active Wasm invocation");
        if let Some(data) = fields.state.take().filter(|data| !data.is_empty()) {
            let key = &host
                .capabilities
                .as_ref()
                .expect("state namespace")
                .namespace;
            self.ctx
                .shared
                .get_or_insert_default::<RequestStates>()
                .0
                .insert(key.clone(), data);
        }
        fields.restore(self.ctx);
    }
}

struct SnapshotBuilder {
    inline: [u8; 64],
    len: usize,
    packed: Vec<u8>,
    limit: usize,
}

impl SnapshotBuilder {
    fn new(limit: usize) -> Self {
        Self {
            inline: [0; 64],
            len: 0,
            packed: Vec::new(),
            limit,
        }
    }

    fn push(&mut self, data: Option<&[u8]>) -> Result<()> {
        let invalid = || format_err!("declared request snapshot exceeds the guest memory limit");
        let length = match data {
            Some(data) => u32::try_from(data.len())
                .ok()
                .filter(|n| *n != u32::MAX)
                .ok_or_else(invalid)?,
            None => u32::MAX,
        };
        let data = data.unwrap_or_default();
        let end = self
            .len
            .checked_add(4)
            .and_then(|n| n.checked_add(data.len()))
            .filter(|n| *n <= self.limit)
            .ok_or_else(invalid)?;
        let marker = length.to_le_bytes();
        if end <= self.inline.len() {
            self.inline[self.len..self.len + 4].copy_from_slice(&marker);
            self.inline[self.len + 4..end].copy_from_slice(data);
        } else {
            if self.packed.is_empty() {
                self.packed.extend_from_slice(&self.inline[..self.len]);
            }
            self.packed.extend_from_slice(&marker);
            self.packed.extend_from_slice(data);
        }
        self.len = end;
        Ok(())
    }

    fn finish(self) -> Snapshot {
        if self.len > self.inline.len() {
            return Snapshot::Packed(self.packed);
        }
        let [a, b, c, d, e, f, g, h] = self.inline.as_chunks::<8>().0 else {
            unreachable!("inline snapshot contains eight words");
        };
        Snapshot::Inline((
            u64::from_le_bytes(*a),
            u64::from_le_bytes(*b),
            u64::from_le_bytes(*c),
            u64::from_le_bytes(*d),
            u64::from_le_bytes(*e),
            u64::from_le_bytes(*f),
            u64::from_le_bytes(*g),
            u64::from_le_bytes(*h),
        ))
    }
}

fn header(map: &HeaderMap, name: &str) -> Option<Vec<u8>> {
    map.get(name).map(|value| value.as_bytes().to_vec())
}

fn headers(map: &HeaderMap, name: &str) -> Vec<Vec<u8>> {
    map.get_all(name)
        .iter()
        .map(|value| value.as_bytes().to_vec())
        .collect()
}

impl types::Host for Host {}

impl request::Host for Host {
    fn header(&mut self, name: String) -> Result<Option<Vec<u8>>> {
        Ok(header(&self.fields()?.request.headers, &name))
    }

    fn headers(&mut self, name: String) -> Result<Vec<Vec<u8>>> {
        Ok(headers(&self.fields()?.request.headers, &name))
    }

    fn method(&mut self) -> Result<String> {
        Ok(self.fields()?.request.method.to_string())
    }

    fn path(&mut self) -> Result<String> {
        Ok(self.fields()?.path()?.into_owned())
    }
    fn raw_path(&mut self) -> Result<String> {
        Ok(self.fields()?.request.path.clone())
    }
    fn port(&mut self) -> Result<u16> {
        Ok(self.fields()?.port)
    }
    fn http_version(&mut self) -> Result<String> {
        Ok(match self.fields()?.version {
            http::Version::HTTP_09 => "0.9",
            http::Version::HTTP_10 => "1.0",
            http::Version::HTTP_11 => "1.1",
            http::Version::HTTP_2 => "2.0",
            http::Version::HTTP_3 => "3.0",
            _ => return Err(format_err!("unknown HTTP version")),
        }
        .into())
    }
    fn uri_captures(&mut self) -> Result<Vec<(String, String)>> {
        Ok(self
            .fields()?
            .captures
            .as_deref()
            .into_iter()
            .flatten()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect())
    }
    fn all_headers(&mut self) -> Result<Vec<(String, Vec<u8>)>> {
        Ok(all_headers(&self.fields()?.request.headers))
    }

    fn query(&mut self) -> Result<Option<String>> {
        Ok(self.fields()?.request.raw_query.clone())
    }

    fn scheme(&mut self) -> Result<String> {
        Ok(self.fields()?.request.scheme.clone())
    }

    fn host(&mut self) -> Result<String> {
        Ok(self.fields()?.request.host.clone())
    }

    fn client_ip(&mut self) -> Result<String> {
        Ok(self.fields()?.request.client_ip.to_string())
    }

    fn body(&mut self) -> Result<Option<Vec<u8>>> {
        Ok(self.fields()?.body()?.map(<[u8]>::to_vec))
    }

    fn route_id(&mut self) -> Result<Option<String>> {
        Ok(self
            .fields()?
            .route
            .as_ref()
            .map(|route| route.route_id.clone()))
    }

    fn route_name(&mut self) -> Result<Option<String>> {
        let fields = self.fields()?;
        let id = fields.route.as_ref().map(|route| route.route_id.as_str());
        Ok(fields
            .entity_name("routes", id)?
            .as_deref()
            .and_then(name)
            .map(str::to_owned))
    }

    fn service_id(&mut self) -> Result<Option<String>> {
        Ok(self
            .fields()?
            .route
            .as_ref()
            .and_then(|route| route.service_id.clone()))
    }

    fn service_name(&mut self) -> Result<Option<String>> {
        let fields = self.fields()?;
        let id = fields
            .route
            .as_ref()
            .and_then(|route| route.service_id.as_deref());
        Ok(fields
            .entity_name("services", id)?
            .as_deref()
            .and_then(name)
            .map(str::to_owned))
    }

    fn request_id(&mut self) -> Result<String> {
        Ok(self.fields()?.request_id.simple().to_string())
    }
}

fn all_headers(headers: &HeaderMap) -> Vec<(String, Vec<u8>)> {
    headers
        .iter()
        .map(|(name, value)| (name.to_string(), value.as_bytes().to_vec()))
        .collect()
}

impl response::Host for Host {
    fn all_headers(&mut self) -> Result<Vec<(String, Vec<u8>)>> {
        Ok(all_headers(&self.response()?.headers))
    }
    fn status(&mut self) -> Result<u16> {
        Ok(self.response()?.status.map_or(0, |status| status.as_u16()))
    }

    fn header(&mut self, name: String) -> Result<Option<Vec<u8>>> {
        Ok(header(&self.response()?.headers, &name))
    }

    fn headers(&mut self, name: String) -> Result<Vec<Vec<u8>>> {
        Ok(headers(&self.response()?.headers, &name))
    }
}

impl consumers::Host for Host {
    fn current(&mut self) -> Result<Option<consumers::Consumer>> {
        let Some(c) = self.fields()?.consumer.as_deref() else {
            return Ok(None);
        };
        let c = c.clone();
        let tags = self
            .fields()?
            .entities()?
            .select("consumers", &c.id)
            .map(|row| consumer_tags(&row))
            .unwrap_or_default();
        Ok(Some(consumers::Consumer {
            id: c.id,
            username: c.username,
            custom_id: c.custom_id,
            tags,
        }))
    }
    fn lookup(&mut self, key: consumers::ConsumerKey) -> Result<Option<consumers::Consumer>> {
        let entities = self.fields()?.entities()?;
        let entity = match key {
            consumers::ConsumerKey::Id(id) => entities.select("consumers", &id),
            consumers::ConsumerKey::Username(name) => {
                entities.select_by("consumers", "username", &name)
            }
            consumers::ConsumerKey::CustomId(id) => {
                entities.select_by("consumers", "custom_id", &id)
            }
        };
        Ok(entity.map(|entity| {
            let consumer = kyorux_plugins::auth::to_consumer(&entity);
            let tags = consumer_tags(&entity);
            consumers::Consumer {
                id: consumer.id,
                username: consumer.username,
                custom_id: consumer.custom_id,
                tags,
            }
        }))
    }

    fn authenticate(&mut self, id: String) -> Result<std::result::Result<(), String>> {
        let Some(fields) = self
            .current
            .as_mut()
            .filter(|fields| fields.phase == Phase::Access)
        else {
            return Ok(Err("authenticate is available only in access".into()));
        };
        let Some(consumer) = fields.entities()?.select("consumers", &id) else {
            return Ok(Err("consumer does not exist".into()));
        };
        fields.identity.consumer = Some(Box::new(kyorux_plugins::auth::to_consumer(&consumer)));
        Ok(Ok(()))
    }

    fn clear_identity_headers(&mut self) -> Result<std::result::Result<(), String>> {
        let Some(fields) = self
            .current
            .as_mut()
            .filter(|fields| fields.phase == Phase::Access)
        else {
            return Ok(Err(
                "clear-identity-headers is available only in access".into()
            ));
        };
        fields.identity.clear = true;
        Ok(Ok(()))
    }
}

impl counters::Host for Host {
    fn incr(
        &mut self,
        name: String,
        key: String,
        by: i64,
        ttl_ms: u64,
    ) -> Result<std::result::Result<i64, String>> {
        let Some(caps) = &self.capabilities else {
            return Ok(Err("counters unavailable".into()));
        };
        let Some(dict) = &self.fields()?.counters else {
            return Ok(Err("counters unavailable".into()));
        };
        Ok(dict
            .incr(
                &caps.namespace,
                &name,
                &key,
                by,
                Duration::from_millis(ttl_ms),
                caps.counter_quota,
            )
            .map_err(str::to_owned))
    }

    fn get(
        &mut self,
        name: String,
        key: String,
    ) -> Result<std::result::Result<Option<i64>, String>> {
        let Some(caps) = &self.capabilities else {
            return Ok(Err("counters unavailable".into()));
        };
        let Some(dict) = &self.fields()?.counters else {
            return Ok(Err("counters unavailable".into()));
        };
        if name.len() + key.len() > 256 {
            return Ok(Err("counter name and key exceed 256 bytes".into()));
        }
        Ok(Ok(dict.get(&caps.namespace, &name, &key)))
    }
}

// The synchronous linker is used to validate and describe every module.
impl outbound_http::Host for Host {
    fn send(
        &mut self,
        _request: outbound_http::Request,
    ) -> Result<std::result::Result<outbound_http::Response, outbound_http::HttpError>> {
        Ok(Err(outbound_http::HttpError::Unavailable))
    }
}

pub(crate) async fn send_http(
    mut store: wasmtime::StoreContextMut<'_, Host>,
    request: outbound_http::Request,
) -> Result<(std::result::Result<outbound_http::Response, outbound_http::HttpError>,)> {
    use outbound_http::HttpError;
    let host = store.data_mut();
    if !host
        .current
        .as_ref()
        .is_some_and(|fields| fields.phase == Phase::Access)
    {
        return Ok((Err(HttpError::Unavailable),));
    }
    let Some(caps) = host.capabilities.clone() else {
        return Ok((Err(HttpError::Unavailable),));
    };
    let Some(http) = &caps.http else {
        return Ok((Err(HttpError::Unavailable),));
    };
    if host.http_calls >= http.calls {
        return Ok((Err(HttpError::CallLimit),));
    }
    host.http_calls += 1;
    host.remaining_ticks = host
        .remaining_ticks
        .saturating_sub(epoch().wrapping_sub(host.cpu_start));
    if host.remaining_ticks == 0 {
        return Err(wasmtime::Trap::Interrupt.into());
    }
    // The epoch clock advances in 10 ms increments. Suspend the guest's
    // budget during HTTP, then resume with the unspent ticks.
    let result = http
        .send(caps.plugin, host.secrets.as_deref(), request)
        .await;
    let host = store.data_mut();
    host.cpu_start = epoch();
    let remaining = host.remaining_ticks;
    store.set_epoch_deadline(remaining);
    Ok((result,))
}

#[cfg(test)]
#[tokio::test]
async fn successive_http_calls_charge_only_guest_ticks() {
    use crate::{Limits, Module, module::new_store, test_support};
    use wasmtime::AsContextMut;

    let limits = Limits::default();
    let module = Module::load(
        &test_support::component(&test_support::guests().host),
        &limits,
    )
    .unwrap();
    let mut store = new_store(&module.pre, &limits);
    let mut ctx = HttpCtx::new(
        RequestInfo {
            method: Method::GET,
            scheme: "http".into(),
            host: "localhost".into(),
            path: "/".into(),
            raw_query: None,
            headers: HeaderMap::new(),
            client_ip: "127.0.0.1".parse().unwrap(),
        },
        Arc::new(kyorux_pdk::MemoryStore::new()),
        Arc::default(),
    );
    let host = store.data_mut();
    host.capabilities = Some(Arc::new(Capabilities {
        namespace: "one".into(),
        plugin: "test",
        counter_quota: 1,
        http: Some(Outbound::new(&Default::default(), 1).unwrap()),
    }));
    host.current = Some(Fields::take(&mut ctx, Phase::Access, Needs::default()));
    host.start_cpu(Duration::from_secs(60));
    let request = || outbound_http::Request {
        method: "GET".into(),
        url: "https://unlisted.test/".into(),
        headers: vec![],
        body: vec![],
    };
    // Advance the guest by a known minimum number of ticks without relying
    // on how often the scheduler runs the clock thread during this test.
    for ticks in [4, 7] {
        let before = store.data().remaining_ticks;
        store.data_mut().cpu_start = epoch().wrapping_sub(ticks);
        assert!(matches!(
            send_http(store.as_context_mut(), request()).await.unwrap(),
            (Err(outbound_http::HttpError::Refused),)
        ));
        assert!(store.data().remaining_ticks <= before - ticks);
    }
    store.data_mut().cpu_start = epoch().wrapping_sub(store.data().remaining_ticks);
    let error = send_http(store.as_context_mut(), request())
        .await
        .unwrap_err();
    assert_eq!(
        error.downcast_ref::<wasmtime::Trap>(),
        Some(&wasmtime::Trap::Interrupt)
    );
}

fn consumer_tags(entity: &serde_json::Value) -> Vec<String> {
    entity["tags"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|tag| tag.as_str().map(str::to_owned))
        .collect()
}

impl Host {
    fn log_context(&self) -> (String, &'static str) {
        self.current.as_ref().map_or_else(
            || ("-".into(), "configure"),
            |f| (f.request_id.simple().to_string(), f.phase.name()),
        )
    }

    pub(crate) fn finish_messages(&mut self) {
        let budget = std::mem::take(&mut self.messages);
        if budget.dropped > 0 {
            let (request_id, phase) = self.log_context();
            dropped_messages(&self.plugin, &request_id, phase, budget.dropped);
        }
    }
}

fn dropped_messages(plugin: &str, request_id: &str, phase: &str, count: u64) {
    tracing::warn!(plugin, request_id, phase, "dropped {count} messages");
}

impl runtime::Host for Host {
    fn write(&mut self, severity: runtime::Level, message: String) -> Result<()> {
        use tracing::Level;
        macro_rules! emit {
            ($level:expr) => {
                if !self.plugin.is_empty()
                    && tracing::event_enabled!($level, plugin, request_id, phase, message)
                    && self.messages.allow($level == Level::ERROR)
                {
                    let (request_id, phase) = self.log_context();
                    let message = self.secrets.as_ref().map_or_else(
                        || "[redacted] (secret metadata unavailable)".into(),
                        |secrets| secrets.message(&message),
                    );
                    tracing::event!($level, plugin = %self.plugin, request_id, phase, "{message}");
                }
            };
        }
        match severity {
            runtime::Level::Debug => emit!(Level::DEBUG),
            runtime::Level::Info => emit!(Level::INFO),
            runtime::Level::Warn => emit!(Level::WARN),
            runtime::Level::Error => emit!(Level::ERROR),
        }
        Ok(())
    }
    fn now(&mut self) -> Result<u64> {
        self.fields()?;
        Ok(std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64)
    }
    fn state(&mut self) -> Result<Vec<u8>> {
        Ok(self.fields()?.state.clone().unwrap_or_default())
    }
    fn set_state(&mut self, data: Vec<u8>) -> Result<std::result::Result<(), String>> {
        if data.len() > MAX_BODY_BYTES {
            return Ok(Err("state exceeds 1 MiB".into()));
        }
        let Some(fields) = self
            .current
            .as_mut()
            .filter(|f| f.phase != Phase::Log && f.state.is_some())
        else {
            return Ok(Err("state is read-only or unavailable".into()));
        };
        fields.state = Some(data);
        Ok(Ok(()))
    }
}
