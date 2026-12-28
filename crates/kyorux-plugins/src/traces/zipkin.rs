use std::{
    net::SocketAddr,
    sync::{Arc, LazyLock},
};

use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use http::{HeaderMap, HeaderName};
use kyorux_pdk::{
    ConfigError, Flow, HttpCtx, LogContext, PdkResult, PluginFactory, PluginInstance, PluginScope,
    PluginSupport, RevisionTasks, StreamLog,
    queue::BatchHandler,
    schema::{ConfigReader, ERR_REQUIRED},
    tracing::{self as trace, Trace},
};
use serde_json::{Map, Value, json};

use super::{
    ExportQueue, Reporter, ZIPKIN,
    propagation::{Incoming, Outgoing, Propagation},
};

const PROTECTED_TAGS: &[&str] = &[
    "error",
    "http.method",
    "http.path",
    "http.status_code",
    "kong.balancer.state",
    "kong.balancer.try",
    "kong.consumer",
    "kong.credential",
    "kong.node.id",
    "kong.route",
    "kong.service",
    "lc",
    "peer.hostname",
];

pub struct ZipkinFactory(pub uuid::Uuid);

impl ZipkinFactory {
    fn build_plugin(
        &self,
        config: &Value,
        id: &str,
    ) -> Result<Arc<dyn PluginInstance>, Vec<ConfigError>> {
        let mut reader = ConfigReader::new(config);
        let target = reader.opt_string("http_endpoint");
        let uri = super::endpoint(&mut reader, "http_endpoint", target);
        let local = reader.string("local_service_name", "kong");
        let default_service = reader.opt_string("default_service_name");
        let sample_ratio = super::fraction(&mut reader, "sample_ratio").unwrap_or(0.001);
        let include_credential = reader
            .bool("include_credential", Some(true))
            .unwrap_or(true);
        let width = super::integer(&mut reader, "traceid_byte_count", 8, 16).unwrap_or(16) as usize;
        if !matches!(width, 8 | 16) {
            reader.error("traceid_byte_count", "expected one of: 8, 16");
        }
        let tags_header = super::configured_header(&mut reader, "tags_header", Some("Zipkin-Tags"));
        let response_header =
            super::configured_header(&mut reader, "http_response_header_for_traceid", None);
        let static_tags = read_static_tags(&mut reader);
        let span_name = reader.string("http_span_name", "method");
        if !matches!(span_name.as_str(), "method" | "method_path") {
            reader.error("http_span_name", "expected one of: method, method_path");
        }
        let flavor = reader.string("phase_duration_flavor", "annotations");
        if !matches!(flavor.as_str(), "annotations" | "tags") {
            reader.error(
                "phase_duration_flavor",
                "expected one of: annotations, tags",
            );
        }
        if local.is_empty() {
            reader.error("local_service_name", "length must be at least 1");
        }
        if default_service.as_deref() == Some("") {
            reader.error("default_service_name", "length must be at least 1");
        }
        let config = super::queue_config(&mut reader, false);
        let client = super::client_config(&mut reader, 2000);
        let propagation = Propagation::parse(&mut reader, true);
        reader.finish()?;
        let queue = uri
            .map(|uri| {
                Reporter::new(uri, client, HeaderMap::new(), "application/json").map(|reporter| {
                    ExportQueue::new(id.to_owned(), config, ZipkinReporter(reporter))
                })
            })
            .transpose()?;
        Ok(Arc::new(Zipkin {
            propagation,
            response_header,
            queue,
            local,
            default_service,
            sample_ratio,
            include_credential,
            width,
            tags_header: tags_header.expect("validated header"),
            static_tags,
            name_with_path: span_name == "method_path",
            annotations: flavor == "annotations",
            node_id: self.0.to_string(),
        }))
    }
}

impl PluginFactory for ZipkinFactory {
    fn name(&self) -> &'static str {
        ZIPKIN
    }
    fn version(&self) -> &'static str {
        crate::KONG_VERSION
    }
    fn priority(&self) -> i32 {
        100000
    }

    fn build(
        &self,
        config: &Value,
        _: PluginScope,
    ) -> Result<Arc<dyn PluginInstance>, Vec<ConfigError>> {
        self.build_plugin(config, ZIPKIN)
    }

    fn build_for_revision(
        &self,
        config: &Value,
        _: PluginScope,
        id: &str,
        _protocols: &[&str],
    ) -> Result<PluginSupport, Vec<ConfigError>> {
        self.build_plugin(config, id).map(PluginSupport::Native)
    }
}

struct Zipkin {
    propagation: Propagation,
    response_header: Option<HeaderName>,
    queue: Option<ExportQueue>,
    local: String,
    default_service: Option<String>,
    sample_ratio: f64,
    include_credential: bool,
    width: usize,
    tags_header: HeaderName,
    static_tags: Map<String, Value>,
    name_with_path: bool,
    annotations: bool,
    node_id: String,
}

#[derive(Clone)]
struct Context {
    trace_id: u128,
    width: usize,
    server_id: u64,
    server_parent: Option<u64>,
    proxy_id: u64,
    sampled: bool,
    proxy_start: u64,
}

impl Zipkin {
    fn context(&self, incoming: &Incoming, proxy_start: u64) -> Context {
        let (trace_id, width) = if let Some(trace) = incoming.trace {
            (trace, 16)
        } else if self.width == 8 {
            (u128::from(trace::new_span_id()), 8)
        } else {
            (trace::new_trace_id(), 16)
        };
        let (server_id, server_parent) = if incoming.reuse {
            (incoming.span, incoming.parent)
        } else {
            (None, incoming.span)
        };
        Context {
            trace_id,
            width,
            server_id: server_id.unwrap_or_else(trace::new_span_id),
            server_parent,
            proxy_id: trace::new_span_id(),
            sampled: incoming
                .sampled
                .unwrap_or_else(|| trace::sample(trace::new_trace_id(), self.sample_ratio)),
            proxy_start,
        }
    }

    fn report(&self, span: Value) {
        if let Some(queue) = &self.queue {
            queue.enqueue(serde_json::to_vec(&span).expect("serializable Zipkin span"));
        }
    }

    fn route_tags(&self, ctx: &HttpCtx, log: &LogContext<'_>) -> Map<String, Value> {
        let mut tags = Map::new();
        if let Some(route) = &ctx.route {
            tags.insert("kong.route".into(), route.route_id.clone().into());
            if let Some(name) = log.route.filter(|name| *name != route.route_id) {
                tags.insert("kong.route_name".into(), name.into());
            }
            if let Some(id) = &route.service_id {
                tags.insert("kong.service".into(), id.clone().into());
            }
            if let Some(name) = log.service {
                tags.insert("kong.service_name".into(), name.into());
            }
        }
        tags
    }

    fn remote(&self, addr: Option<SocketAddr>, service: Option<&str>) -> Value {
        let mut endpoint = Map::new();
        if let Some(service) = service.or(self.default_service.as_deref()) {
            endpoint.insert("serviceName".into(), service.into());
        }
        if let Some(addr) = addr {
            endpoint.insert("port".into(), addr.port().into());
            endpoint.insert(
                if addr.is_ipv4() { "ipv4" } else { "ipv6" }.into(),
                addr.ip().to_string().into(),
            );
        }
        if endpoint.is_empty() {
            Value::Null
        } else {
            Value::Object(endpoint)
        }
    }

    fn spans(&self, ctx: &HttpCtx, log: &LogContext<'_>, trace: &Trace, state: &Context) {
        let method = ctx.request.method.as_str();
        let path = &trace.request_path;
        let name = if self.name_with_path {
            format!("{method} {path}")
        } else {
            method.to_owned()
        };
        let now = trace.completed_at;
        let phases = &trace.phases;
        let proxy_end = phases.body_end.unwrap_or(now);
        let mut server = ReportSpan::new(
            state,
            state.server_id,
            state.server_parent,
            &name,
            "SERVER",
            trace.started_at,
            now,
        );
        let mut proxy = ReportSpan::new(
            state,
            state.proxy_id,
            Some(state.server_id),
            &format!("{name} (proxy)"),
            "CLIENT",
            state.proxy_start,
            proxy_end,
        );
        server.tags.extend([
            ("lc".into(), "kong".into()),
            ("http.method".into(), method.into()),
            ("http.host".into(), ctx.request.host.clone().into()),
            ("http.path".into(), path.clone().into()),
            (
                "http.protocol".into(),
                format!("HTTP/{}", trace.http_version).into(),
            ),
        ]);
        server.tags.extend(self.static_tags.clone());
        request_tags(&ctx.request.headers, &self.tags_header, &mut server.tags);
        if let Some(status) = log.status {
            server
                .tags
                .insert("http.status_code".into(), status.as_str().into());
        }
        if let Some(consumer) = ctx.client.consumer() {
            server
                .tags
                .insert("kong.consumer".into(), consumer.id.clone().into());
        }
        if self.include_credential
            && let Some(credential) = ctx.client.credential()
        {
            server
                .tags
                .insert("kong.credential".into(), credential.id.clone().into());
        }
        server
            .tags
            .insert("kong.node.id".into(), self.node_id.clone().into());
        server.remote = self.remote(
            trace
                .client_port
                .map(|port| SocketAddr::new(ctx.request.client_ip, port)),
            None,
        );

        proxy.tags = self.route_tags(ctx, log);
        if let Some(attempt) = trace.attempts.last() {
            proxy
                .tags
                .insert("peer.hostname".into(), attempt.hostname.clone().into());
        }
        proxy.remote = self.remote(trace.attempts.last().and_then(|a| a.address), log.service);
        if self.annotations {
            // Kong records rewrite on the server span and other phases on the proxy span.
            if let Some(end) = phases.rewrite_end {
                server.annotate("krf", end);
            }
            server.annotate("krs", phases.rewrite_start.unwrap_or(trace.started_at));
            for (event, at) in [
                ("khs", phases.header_start),
                ("khf", phases.body_start),
                ("kbs", phases.body_start),
                (
                    "kas",
                    Some(phases.access_start.unwrap_or(state.proxy_start)),
                ),
                ("kaf", Some(phases.access_end.unwrap_or(proxy_end))),
                ("khf", phases.body_start.is_none().then_some(now)),
                ("kbf", Some(now)),
            ] {
                if let Some(at) = at {
                    proxy.annotate(event, at);
                }
            }
        } else {
            server.duration_tag(
                "rewrite",
                phases
                    .rewrite_end
                    .zip(phases.rewrite_start)
                    .map(|(end, start)| end - start),
            );
            proxy.duration_tag(
                "access",
                phases
                    .access_end
                    .zip(phases.access_start)
                    .map(|(end, start)| end - start),
            );
            proxy.duration_tag(
                "header_filter",
                phases
                    .header_end
                    .zip(phases.header_start)
                    .map(|(end, start)| end - start),
            );
            proxy.duration_tag(
                "body_filter",
                phases.body_start.map(|_| phases.body_duration),
            );
        }

        for (i, attempt) in trace.attempts.iter().enumerate() {
            let n = i + 1;
            let name = format!("{name} (balancer try {n})");
            let mut span = ReportSpan::new(
                state,
                trace::new_span_id(),
                Some(state.server_id),
                &name,
                "CLIENT",
                attempt.started,
                attempt.connected.unwrap_or(now),
            );
            span.tags = self.route_tags(ctx, log);
            span.tags
                .insert("kong.balancer.try".into(), n.to_string().into());
            if n < trace.attempts.len() {
                span.tags.insert("error".into(), "true".into());
                if let Some(state) = attempt.state {
                    span.tags.insert("kong.balancer.state".into(), state.into());
                }
                if let Some(status) = attempt.status {
                    span.tags
                        .insert("http.status_code".into(), status.to_string().into());
                }
            }
            span.remote = self.remote(attempt.address, log.service);
            self.report(span.json(&self.local));
        }
        self.report(proxy.json(&self.local));
        self.report(server.json(&self.local));
    }
}

#[async_trait]
impl PluginInstance for Zipkin {
    fn instrumented_phases(&self) -> kyorux_pdk::InstrumentedPhases {
        kyorux_pdk::InstrumentedPhases {
            access: true,
            header_filter: true,
        }
    }

    fn init(&self, tasks: &mut RevisionTasks) -> PdkResult<()> {
        self.queue
            .as_ref()
            .map_or(Ok(()), |queue| queue.init(tasks))
    }

    async fn access(&self, ctx: &mut HttpCtx) -> PdkResult<Flow> {
        let Some(trace) = &mut ctx.trace else {
            return Ok(Flow::Continue);
        };
        let incoming = self.propagation.extract(&ctx.upstream.headers);
        let state = self.context(
            &incoming,
            trace.phases.access_start.unwrap_or_else(|| trace.now()),
        );
        self.propagation.inject(
            &mut ctx.upstream,
            &mut trace.formats,
            &incoming,
            Outgoing {
                trace: state.trace_id,
                span: state.proxy_id,
                parent: Some(state.server_id),
                sampled: if state.sampled {
                    Some(true)
                } else {
                    incoming.sampled
                },
            },
        );
        ctx.shared.insert(state);
        Ok(Flow::Continue)
    }

    fn header_filter(&self, ctx: &mut HttpCtx) -> PdkResult<()> {
        let Some(trace) = &ctx.trace else {
            return Ok(());
        };
        let state = ctx.shared.get::<Context>().cloned().unwrap_or_else(|| {
            self.context(
                &self.propagation.extract(&ctx.upstream.headers),
                trace.phases.header_start.unwrap_or_else(|| trace.now()),
            )
        });
        super::response_trace_header(
            &mut ctx.response.headers,
            self.response_header.as_ref(),
            state.trace_id,
            state.width,
        );
        ctx.shared.insert(state);
        Ok(())
    }

    fn stream_log(&self, log: &StreamLog<'_>) {
        if self.queue.is_none() {
            return;
        }
        let start = log.started_at_ms * 1000;
        let end = start + log.elapsed.as_micros() as u64;
        let state = self.context(&Incoming::default(), start);
        if !state.sampled {
            return;
        }
        let mut server = ReportSpan::new(
            &state,
            state.server_id,
            None,
            "stream",
            "SERVER",
            start,
            end,
        );
        server.tags.extend(self.static_tags.clone());
        server.tags.insert("lc".into(), "kong".into());
        server
            .tags
            .insert("kong.node.id".into(), self.node_id.clone().into());
        server.remote = self.remote(Some(log.client), None);
        let mut tags = Map::new();
        if let Some(id) = log.route_id {
            tags.insert("kong.route".into(), id.to_string().into());
        }
        if let Some(id) = log.service_id {
            tags.insert("kong.service".into(), id.to_string().into());
        }
        let mut proxy = ReportSpan::new(
            &state,
            state.proxy_id,
            Some(state.server_id),
            "stream (proxy)",
            "CLIENT",
            start,
            end,
        );
        proxy.tags.clone_from(&tags);
        proxy.remote = self.remote(
            log.attempts.last().map(|attempt| attempt.address),
            log.service,
        );
        if let Some(attempt) = log.attempts.last() {
            proxy
                .tags
                .insert("peer.hostname".into(), attempt.hostname.clone().into());
        }
        if self.annotations {
            if log.route_id.is_some() {
                proxy.annotate("kps", start);
            }
            proxy.annotate("kpf", start + log.gateway_time.as_micros() as u64);
        } else {
            proxy.duration_tag(
                "preread",
                log.route_id.map(|_| log.gateway_time.as_micros() as u64),
            );
        }
        for (index, attempt) in log.attempts.iter().enumerate() {
            let at = start + attempt.started.as_micros() as u64;
            let name = format!("stream (balancer try {})", index + 1);
            let mut span = ReportSpan::new(
                &state,
                trace::new_span_id(),
                Some(state.server_id),
                &name,
                "CLIENT",
                at,
                at + (attempt.selection + attempt.connected).as_micros() as u64,
            );
            span.tags.clone_from(&tags);
            span.tags
                .insert("kong.balancer.try".into(), (index + 1).to_string().into());
            if let Some(code) = attempt.failure.filter(|_| index + 1 < log.attempts.len()) {
                span.tags.extend([
                    ("error".into(), "true".into()),
                    ("kong.balancer.state".into(), "failed".into()),
                    ("http.status_code".into(), code.to_string().into()),
                ]);
            }
            span.remote = self.remote(Some(attempt.address), log.service);
            self.report(span.json(&self.local));
        }
        self.report(proxy.json(&self.local));
        self.report(server.json(&self.local));
    }

    fn log(&self, ctx: &HttpCtx, log: &LogContext<'_>) {
        if self.queue.is_some()
            && let Some(trace) = &ctx.trace
        {
            let fallback;
            let state = match ctx.shared.get::<Context>() {
                Some(state) => state,
                None => {
                    fallback = self.context(
                        &self.propagation.extract(&ctx.upstream.headers),
                        trace.completed_at,
                    );
                    &fallback
                }
            };
            if state.sampled {
                self.spans(ctx, log, trace, state);
            }
        }
    }
}

struct ReportSpan {
    data: Value,
    tags: Map<String, Value>,
    remote: Value,
    annotations: Vec<Value>,
}

impl ReportSpan {
    fn new(
        state: &Context,
        id: u64,
        parent: Option<u64>,
        name: &str,
        kind: &str,
        start: u64,
        end: u64,
    ) -> Self {
        let width = state.width * 2;
        let trace_id = state.trace_id;
        let mut data = json!({
            "traceId": format!("{trace_id:0width$x}"), "id": format!("{id:016x}"),
            "name": name, "kind": kind, "timestamp": start / 1000, "duration": end.saturating_sub(start) / 1000,
        });
        if let Some(parent) = parent {
            data["parentId"] = format!("{parent:016x}").into();
        }
        Self {
            data,
            tags: Map::new(),
            remote: Value::Null,
            annotations: Vec::new(),
        }
    }

    fn annotate(&mut self, value: &str, time: u64) {
        self.annotations
            .push(json!({"value": value, "timestamp": time / 1000}));
    }

    fn duration_tag(&mut self, phase: &str, ns: Option<u64>) {
        if let Some(ns) = ns {
            self.tags.insert(
                format!("kong.{phase}.duration_ms"),
                (ns / 1_000_000).to_string().into(),
            );
        }
    }

    fn json(mut self, service: &str) -> Value {
        self.data["localEndpoint"] = json!({"serviceName": service});
        self.data["remoteEndpoint"] = self.remote;
        self.tags.retain(|_, v| v.as_str() != Some(""));
        if !self.tags.is_empty() {
            self.data["tags"] = Value::Object(self.tags);
        }
        if !self.annotations.is_empty() {
            self.data["annotations"] = Value::Array(self.annotations);
        }
        self.data
    }
}

fn read_static_tags(reader: &mut ConfigReader<'_>) -> Map<String, Value> {
    let mut tags = Map::new();
    if let Some(value) = reader.value("static_tags").filter(|v| !v.is_null()) {
        if let Some(items) = value.as_array() {
            for (i, item) in items.iter().enumerate() {
                let mut tag = ConfigReader::new(item);
                let name = tag.opt_string("name").filter(|name| !name.is_empty());
                let value = tag.opt_string("value").filter(|value| !value.is_empty());
                if name.is_none() {
                    tag.error("name", ERR_REQUIRED);
                }
                if value.is_none() {
                    tag.error("value", ERR_REQUIRED);
                }
                if let (Some(name), Some(value)) = (name, value) {
                    if PROTECTED_TAGS.contains(&name.as_str()) {
                        tag.error("name", "protected Zipkin tag");
                    } else if tags.insert(name.clone(), value.into()).is_some() {
                        tag.error("name", format!("repeated tags are not allowed: {name}"));
                    }
                }
                super::nested(reader, &format!("static_tags[{i}]"), tag.finish());
            }
        } else {
            reader.error("static_tags", "expected an array");
        }
    }
    tags
}

fn request_tags(headers: &HeaderMap, name: &HeaderName, tags: &mut Map<String, Value>) {
    static TAG: LazyLock<regex::bytes::Regex> = LazyLock::new(|| {
        regex::bytes::Regex::new(r"(?s-u)^\s*(\S+)\s*=\s*(.*\S)\s*$").expect("Lua tag pattern")
    });
    let mut invalid = 0;
    for header in headers.get_all(name) {
        for item in header
            .as_bytes()
            .split(|&byte| byte == b';')
            .filter(|item| !item.is_empty())
        {
            if let Some(pair) = TAG.captures(item) {
                tags.insert(
                    String::from_utf8_lossy(&pair[1]).into_owned(),
                    String::from_utf8_lossy(&pair[2]).into_owned().into(),
                );
            } else {
                invalid += 1;
            }
        }
    }
    if invalid > 0 {
        tracing::warn!(invalid, "could not parse request Zipkin tags");
    }
}

struct ZipkinReporter(Reporter);

#[async_trait]
impl BatchHandler for ZipkinReporter {
    async fn send(&self, batch: &[Bytes]) -> bool {
        let mut payload = BytesMut::new();
        payload.extend_from_slice(b"[");
        for (i, span) in batch.iter().enumerate() {
            if i > 0 {
                payload.extend_from_slice(b",");
            }
            payload.extend_from_slice(span);
        }
        payload.extend_from_slice(b"]");
        self.0
            .post(payload.freeze(), |status| status.is_success())
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zipkin_tags_keep_good_values_from_repeated_headers() {
        let name = HeaderName::from_static("zipkin-tags");
        let mut headers = HeaderMap::new();
        headers.append(
            &name,
            "bad; team = gateway; duplicate = old".parse().unwrap(),
        );
        headers.append(&name, "duplicate = new; empty=; path=/a/b".parse().unwrap());
        let mut tags = Map::new();
        request_tags(&headers, &name, &mut tags);
        assert_eq!(
            Value::Object(tags),
            json!({"team":"gateway", "duplicate":"new", "path":"/a/b"})
        );
    }
}
