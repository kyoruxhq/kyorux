use std::{net::SocketAddr, time::Instant};

use http::Version;
use kyorux_config::Uuid;
use kyorux_pdk::{
    HttpCtx, LogFields,
    tracing::{self as pdk_tracing, Instrumentation, SpanKind, Trace, UpstreamAttempt},
};
use pingora_error::Error;
use pingora_proxy::Session;
use serde_json::json;

use crate::{plugin_call::call, proxy::FILTER_FAILED, revision::ChainEntry};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Exporters {
    Zipkin,
    OpenTelemetry,
}

impl Exporters {
    pub fn from_names<'a>(names: impl Iterator<Item = &'a str>) -> Option<Self> {
        names
            .filter_map(|name| match name {
                kyorux_plugins::traces::ZIPKIN => Some(Self::Zipkin),
                kyorux_plugins::traces::OPENTELEMETRY => Some(Self::OpenTelemetry),
                _ => None,
            })
            .reduce(|a, b| if a == Self::OpenTelemetry { a } else { b })
    }

    pub fn instrumentation(self, settings: Instrumentation) -> Instrumentation {
        match self {
            Self::Zipkin => Instrumentation::default(),
            Self::OpenTelemetry => settings,
        }
    }
}

pub fn settings(instrumentation: &str, sampling_rate: f64) -> anyhow::Result<Instrumentation> {
    anyhow::ensure!(
        (0.0..=1.0).contains(&sampling_rate),
        "tracing_sampling_rate must be between 0 and 1"
    );
    let mut result = Instrumentation {
        sampling_rate,
        ..Default::default()
    };
    let values: Vec<&str> = instrumentation
        .split(',')
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .collect();
    for value in &values {
        match *value {
            "off" if values.len() == 1 => {}
            "off" => {
                anyhow::bail!("invalid tracing types: off, other types are mutually exclusive")
            }
            "all" => {}
            "request" => result.request = true,
            "router" => result.router = true,
            "balancer" => result.balancer = true,
            "dns_query" => result.dns_query = true,
            "plugin_access" => result.plugin_access = true,
            "plugin_header_filter" => result.plugin_header_filter = true,
            // No native plugin implements rewrite and the declarative engine
            // has no database connector to instrument.
            "plugin_rewrite" | "db_query" | "http_client" | "plugin_header_filter:before" => (),
            other => {
                anyhow::bail!("invalid tracing type: {other}")
            }
        }
    }
    result.request = !values.is_empty() && values != ["off"];
    if values.first() == Some(&"all") {
        result = Instrumentation {
            request: true,
            router: true,
            balancer: true,
            dns_query: true,
            plugin_access: true,
            plugin_header_filter: true,
            sampling_rate,
        };
    }
    Ok(result)
}

pub fn begin(
    pdk: &mut HttpCtx,
    session: &Session,
    instrumentation: Instrumentation,
    start: Instant,
    request_id: Uuid,
    router: (Instant, Instant),
    proxy_source: Option<SocketAddr>,
) {
    let client_port = proxy_source
        .as_ref()
        .or_else(|| session.client_addr()?.as_inet())
        .map(SocketAddr::port);
    let version = match session.req_header().version {
        Version::HTTP_10 => "1.0",
        Version::HTTP_2 => "2",
        _ => "1.1",
    };
    let mut trace = Trace::new(instrumentation, start, client_port, version);
    trace.request_path = kyorux_router::normalize_path(&pdk.request.path)
        .unwrap_or_else(|| std::borrow::Cow::Borrowed(&pdk.request.path))
        .into_owned();
    let (router_start, router_end) = (trace.at(router.0), trace.at(router.1));
    trace.phases.rewrite_start = Some(trace.started_at);
    trace.phases.rewrite_end = Some(router_start);
    trace.phases.access_start = Some(router_start);
    if instrumentation.request {
        let root = trace.start("kong", SpanKind::Server, trace.started_at);
        let req = &pdk.request;
        let ip = req.client_ip.to_string();
        let uri = String::from_utf8_lossy(session.req_header().raw_path());
        trace.spans[root].attributes = [
            ("http.method".into(), req.method.as_str().into()),
            (
                "http.url".into(),
                format!("{}://{}{uri}", req.scheme, req.host).into(),
            ),
            ("http.host".into(), req.host.clone().into()),
            ("http.scheme".into(), req.scheme.clone().into()),
            (
                "http.flavor".into(),
                if version == "2" { "2.0" } else { version }.into(),
            ),
            ("http.client_ip".into(), ip.clone().into()),
            ("net.peer.ip".into(), ip.into()),
            (
                "kong.request.id".into(),
                request_id.simple().to_string().into(),
            ),
        ]
        .into_iter()
        .collect();
    }
    if instrumentation.router {
        let span = trace.start("kong.router", SpanKind::Internal, router_start);
        trace.finish(span, router_end);
    }
    if instrumentation.balancer {
        trace.balancer_id = Some(pdk_tracing::new_span_id());
    }
    pdk.trace = Some(Box::new(trace));
}

pub fn start_access(pdk: &mut HttpCtx, entry: &ChainEntry) -> Option<usize> {
    let trace = pdk.trace.as_mut()?;
    (trace.instrumentation.plugin_access
        && call(entry.name, "instrumented_phases", || {
            entry.instance.instrumented_phases()
        })
        .is_ok_and(|phases| phases.access))
    .then(|| trace.start_plugin("access", entry.name))
}

pub fn redact_request_url(pdk: &mut HttpCtx) {
    if let Some(fields) = pdk.shared.get::<LogFields>()
        && let Some(trace) = &mut pdk.trace
        && let Some(root) = trace.spans.first_mut()
        && let Some(url) = root.attributes.get_mut("http.url")
        && let Some(redacted) = url.as_str().and_then(|url| fields.redact_query(url))
    {
        *url = redacted.into();
    }
}

pub fn finish_plugin(pdk: &mut HttpCtx, span: Option<usize>, error: Option<&kyorux_pdk::PdkError>) {
    if let Some(span) = span
        && let Some(trace) = &mut pdk.trace
        && span < trace.spans.len()
    {
        let now = trace.now();
        if let Some(error) = error {
            trace.spans[span].record_error(error.to_string(), now);
        }
        trace.finish(span, now);
    }
}

pub fn header_filter(
    pdk: &mut HttpCtx,
    chain: &[std::sync::Arc<ChainEntry>],
) -> pingora_error::Result<()> {
    if let Some(trace) = &mut pdk.trace {
        trace.phases.header_start = Some(trace.now());
    }
    for entry in chain {
        if pdk.failed_wasm_plugin == Some(entry.name) {
            continue;
        }
        let span = pdk.trace.as_mut().and_then(|trace| {
            (trace.instrumentation.plugin_header_filter
                && call(entry.name, "instrumented_phases", || {
                    entry.instance.instrumented_phases()
                })
                .is_ok_and(|phases| phases.header_filter))
            .then(|| trace.start_plugin("header_filter", entry.name))
        });
        let status = pdk.response.status;
        let result = call(entry.name, "header_filter", || {
            entry.instance.header_filter(pdk)
        })
        .and_then(std::convert::identity);
        finish_plugin(pdk, span, result.as_ref().err());
        if let Err(e) = result {
            if matches!(e, kyorux_pdk::PdkError::PluginPanicked) {
                pdk.response.status = pdk.response.status.or(status);
            }
            tracing::error!(plugin = entry.name, error = %e, "header_filter failed");
            return Err(Error::new(FILTER_FAILED));
        }
    }
    for entry in chain {
        if pdk.failed_wasm_plugin == Some(entry.name) {
            continue;
        }
        let status = pdk.response.status;
        if call(entry.name, "after_header_filter", || {
            entry.instance.after_header_filter(pdk)
        })
        .is_err()
        {
            pdk.response.status = pdk.response.status.or(status);
            return Err(Error::new(FILTER_FAILED));
        }
    }
    if let Some(trace) = &mut pdk.trace {
        trace.phases.header_end = Some(trace.now());
    }
    Ok(())
}

pub fn body_start(pdk: &mut HttpCtx) -> Option<u64> {
    let trace = pdk.trace.as_mut()?;
    let now = trace.now();
    trace.phases.body_start.get_or_insert(now);
    Some(now)
}

pub fn body_end(pdk: &mut HttpCtx, start: Option<u64>, end: bool) {
    if let Some(start) = start
        && let Some(trace) = &mut pdk.trace
    {
        let now = trace.now();
        trace.phases.body_duration += now - start;
        if end {
            trace.phases.body_end = Some(now);
        }
    }
}

pub fn attempt(
    trace: Option<&mut Trace>,
    started: Option<u64>,
    addr: Option<SocketAddr>,
    hostname: &str,
) {
    if let Some(trace) = trace
        && let Some(started) = started
    {
        // Kong only enters the balancer phase after a successful initial selection.
        if addr.is_none() && trace.attempts.is_empty() {
            return;
        }
        let connected = addr.is_none().then(|| trace.now());
        trace.attempts.push(UpstreamAttempt {
            started,
            connected,
            address: addr,
            hostname: hostname.into(),
            status: None,
            state: None,
        });
    }
}

pub fn connected(trace: &mut Trace) {
    let now = trace.now();
    if let Some(attempt) = trace.attempts.last_mut() {
        attempt.connected = Some(now);
    }
}

pub fn failed(trace: &mut Trace, status: u16, state: &'static str) {
    let now = trace.now();
    if let Some(attempt) = trace.attempts.last_mut() {
        attempt.connected.get_or_insert(now);
        attempt.status = Some(status);
        attempt.state = Some(state);
    }
}

pub fn dns_start(trace: Option<&mut Trace>) -> Option<usize> {
    let trace = trace?;
    trace
        .instrumentation
        .dns_query
        .then(|| trace.start("kong.dns", SpanKind::Client, trace.now()))
}

pub fn dns_finish(
    trace: Option<&mut Trace>,
    span: Option<usize>,
    host: &str,
    port: u16,
    addr: Option<SocketAddr>,
) {
    if let Some(trace) = trace
        && let Some(index) = span
    {
        let now = trace.now();
        let span = &mut trace.spans[index];
        span.attributes
            .insert("dns.record.domain".into(), host.into());
        span.attributes
            .insert("dns.record.port".into(), json!(port));
        if let Some(addr) = addr {
            span.attributes
                .insert("dns.record.ip".into(), addr.ip().to_string().into());
        } else {
            span.record_error("name resolution failed", now);
        }
        trace.finish(index, now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kyorux_pdk::{MemoryStore, RequestInfo};
    use std::sync::Arc;

    #[test]
    fn trace_keeps_public_query_arguments_and_redacts_private_ones() {
        let mut pdk = HttpCtx::new(
            RequestInfo {
                method: http::Method::GET,
                scheme: "https".into(),
                host: "example.test".into(),
                path: "/resource".into(),
                raw_query: None,
                headers: http::HeaderMap::new(),
                client_ip: "127.0.0.1".parse().unwrap(),
            },
            Arc::new(MemoryStore::new()),
            Arc::default(),
        );
        let mut trace = Trace::new(Instrumentation::default(), Instant::now(), None, "1.1");
        let root = trace.start("kong", SpanKind::Server, trace.started_at);
        trace.spans[root].attributes.insert(
            "http.url".into(),
            "https://example.test/resource?%61pikey=first&keep=1&apikey=second".into(),
        );
        pdk.trace = Some(Box::new(trace));
        pdk.shared.insert(LogFields {
            private_query: vec!["apikey".into()],
            ..Default::default()
        });
        redact_request_url(&mut pdk);
        assert_eq!(
            pdk.trace.unwrap().spans[root].attributes["http.url"],
            "https://example.test/resource?%61pikey=REDACTED&keep=1&apikey=REDACTED"
        );
    }
}
