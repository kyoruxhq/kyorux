use std::collections::BTreeMap;
use std::fmt::Write;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};

use kyorux_pdk::{LogContext, ResponseSource, StreamLog};
use lru::LruCache;

use super::Prometheus;

const KONG_BUCKETS: [u64; 17] = [
    1, 2, 5, 7, 10, 15, 20, 30, 50, 75, 100, 200, 500, 750, 1000, 3000, 6000,
];
const PROXY_BUCKETS: [u64; 13] = [
    25, 50, 80, 100, 250, 400, 700, 1000, 2000, 5000, 10000, 30000, 60000,
];
const AI_BUCKETS: [u64; 14] = [
    250, 500, 1000, 1500, 2000, 2500, 3000, 3500, 4000, 4500, 5000, 10000, 30000, 60000,
];
const TOKEN_TYPES: [&str; 3] = ["prompt_tokens", "completion_tokens", "total_tokens"];
const SHARDS: usize = 32;

static NEXT_SHARD: AtomicUsize = AtomicUsize::new(0);
thread_local! {
    static SHARD: usize = NEXT_SHARD.fetch_add(1, Relaxed) % SHARDS;
}

const MAX_LABEL_BYTES: usize = 1024;
const MIN_SHARD_BUDGET: usize = 16 * 1024;

#[derive(Hash, Eq, PartialEq)]
enum Labels {
    Ai(Box<[String; 6]>),
    Route {
        service: String,
        route: String,
        consumer: Option<String>,
    },
}

impl Labels {
    fn new(service: &str, route: &str, consumer: Option<&str>) -> Self {
        let (service, route) = if service.len() > MAX_LABEL_BYTES || route.len() > MAX_LABEL_BYTES {
            ("", "")
        } else {
            (service, route)
        };
        Self::Route {
            service: service.into(),
            route: route.into(),
            consumer: consumer.map(|name| {
                if name.len() > MAX_LABEL_BYTES {
                    "".into()
                } else {
                    name.into()
                }
            }),
        }
    }

    fn bytes(&self) -> usize {
        match self {
            Self::Route {
                service,
                route,
                consumer,
            } => service.len() + route.len() + consumer.as_ref().map_or(0, String::len),
            Self::Ai(values) => {
                std::mem::size_of_val(values.as_ref())
                    + values.iter().map(String::len).sum::<usize>()
            }
        }
    }
}

enum Sample {
    Ai(Box<AiSeries>),
    Latencies(Box<Latencies>),
    Client(ClientSeries),
}

impl Sample {
    fn size(&self, label_bytes: usize) -> usize {
        160 + label_bytes
            + std::mem::size_of::<(Labels, Sample)>()
            + match self {
                Self::Ai(_) => std::mem::size_of::<AiSeries>(),
                Self::Latencies(_) => std::mem::size_of::<Latencies>(),
                Self::Client(client) => 48 * client.status.len(),
            }
    }
}

struct Shard {
    series: LruCache<Labels, Sample>,
    bytes: usize,
    capacity: usize,
}

#[derive(Default)]
struct AiSeries {
    requests: u64,
    cost: f64,
    tokens: [u64; 3],
    latency: Histogram<{ AI_BUCKETS.len() }>,
}

type AiMetrics = BTreeMap<[String; 6], AiSeries>;
type Routes = BTreeMap<String, BTreeMap<String, RouteSeries>>;

impl Shard {
    fn new(capacity: usize) -> Self {
        Self {
            series: LruCache::unbounded(),
            bytes: 0,
            capacity,
        }
    }

    fn record(
        &mut self,
        labels: Labels,
        init: impl FnOnce() -> Sample,
        update: impl FnOnce(&mut Sample),
    ) {
        let label_bytes = labels.bytes();
        let mut created = false;
        let sample = self.series.get_or_insert_mut(labels, || {
            created = true;
            init()
        });
        let previous = if created { 0 } else { sample.size(label_bytes) };
        update(sample);
        let size = sample.size(label_bytes);
        self.bytes -= previous;
        if size > self.capacity {
            self.series.pop_mru();
            return;
        }
        while self.bytes > self.capacity - size {
            let (labels, sample) = self.series.pop_lru().expect("charged series");
            self.bytes -= sample.size(labels.bytes());
        }
        self.bytes += size;
    }

    fn latencies(&mut self, service: &str, route: &str, update: impl FnOnce(&mut Latencies)) {
        self.record(
            Labels::new(service, route, None),
            || Sample::Latencies(Box::default()),
            |sample| {
                if let Sample::Latencies(latency) = sample {
                    update(latency);
                }
            },
        );
    }

    fn client(
        &mut self,
        service: &str,
        route: &str,
        consumer: &str,
        status: Option<(u16, bool)>,
        (ingress, egress): (u64, u64),
    ) {
        self.record(
            Labels::new(service, route, Some(consumer)),
            || Sample::Client(ClientSeries::default()),
            |sample| {
                if let Sample::Client(client) = sample {
                    if let Some(status) = status {
                        *client.status.entry(status).or_default() += 1;
                    }
                    client.ingress += ingress;
                    client.egress += egress;
                }
            },
        );
    }

    fn merge_into(&self, routes: &mut Routes, ai: &mut AiMetrics) {
        for (labels, series) in &self.series {
            let Labels::Route {
                service,
                route,
                consumer,
            } = labels
            else {
                if let (Labels::Ai(values), Sample::Ai(sample)) = (labels, series) {
                    let total = ai.entry(values.as_ref().clone()).or_default();
                    total.requests += sample.requests;
                    total.cost += sample.cost;
                    for (n, delta) in total.tokens.iter_mut().zip(sample.tokens) {
                        *n = n.saturating_add(delta);
                    }
                    total.latency.merge(sample.latency.clone());
                }
                continue;
            };
            let route = routes
                .entry(service.clone())
                .or_default()
                .entry(route.clone())
                .or_default();
            match series {
                Sample::Ai(_) => unreachable!("AI labels"),
                Sample::Latencies(series) => {
                    route.kong.merge(series.kong.clone());
                    route.request.merge(series.request.clone());
                    route.upstream.merge(series.upstream.clone());
                }
                Sample::Client(series) => {
                    let client = route
                        .clients
                        .entry(consumer.clone().expect("client labels"))
                        .or_default();
                    client.ingress += series.ingress;
                    client.egress += series.egress;
                    for (&status, count) in &series.status {
                        *client.status.entry(status).or_default() += count;
                    }
                }
            }
        }
    }
}

/// Process-wide exporter shared by the proxy and status listener across config revisions.
pub struct Metrics {
    node_id: uuid::Uuid,
    accepted: AtomicU64,
    active: AtomicU64,
    requests: AtomicU64,
    // Pin each worker's updates to one shard, including traffic to the same route.
    series: Vec<Mutex<Shard>>,
    stream: Mutex<Shard>,
}

impl Default for Metrics {
    fn default() -> Self {
        Self::with_capacities(5 * 1024 * 1024, 5 * 1024 * 1024)
    }
}

pub struct ActiveConnection<'a>(&'a AtomicU64);

impl Drop for ActiveConnection<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Relaxed);
    }
}

impl Metrics {
    pub fn with_capacities(http: usize, stream: usize) -> Self {
        let shards = (http / MIN_SHARD_BUDGET).clamp(1, SHARDS);
        Self {
            node_id: uuid::Uuid::new_v4(),
            accepted: AtomicU64::new(0),
            active: AtomicU64::new(0),
            requests: AtomicU64::new(0),
            series: (0..shards)
                .map(|_| Mutex::new(Shard::new(http / shards)))
                .collect(),
            stream: Mutex::new(Shard::new(stream)),
        }
    }

    pub fn node_id(&self) -> uuid::Uuid {
        self.node_id
    }

    pub fn server_counts(&self) -> (u64, u64, u64) {
        (
            self.accepted.load(Relaxed),
            self.active.load(Relaxed),
            self.requests.load(Relaxed),
        )
    }

    pub fn connection_opened(&self) -> ActiveConnection<'_> {
        self.accepted.fetch_add(1, Relaxed);
        self.active.fetch_add(1, Relaxed);
        ActiveConnection(&self.active)
    }

    pub fn request_received(&self) {
        self.requests.fetch_add(1, Relaxed);
    }

    pub(super) fn record(
        &self,
        config: &Prometheus,
        log: &LogContext<'_>,
        route: &str,
        consumer: &str,
    ) {
        let shard = SHARD.with(|index| index % self.series.len());
        let mut shard = self.series[shard].lock().unwrap();
        let service = log.service.unwrap_or_default();
        if config.latency {
            shard.latencies(service, route, |series| {
                series
                    .kong
                    .observe(log.gateway_time.as_millis() as u64, &KONG_BUCKETS);
                series
                    .request
                    .observe(log.request_time.as_millis() as u64, &PROXY_BUCKETS);
                if let Some(time) = log.upstream_time {
                    series
                        .upstream
                        .observe(time.as_millis() as u64, &PROXY_BUCKETS);
                }
            });
        }
        if config.status || config.bandwidth {
            shard.client(
                service,
                route,
                consumer,
                if config.status {
                    log.status
                        .map(|code| (code.as_u16(), log.source == ResponseSource::Service))
                } else {
                    None
                },
                if config.bandwidth {
                    (log.ingress_bytes, log.egress_bytes)
                } else {
                    (0, 0)
                },
            );
        }
    }

    pub(super) fn record_ai(&self, fields: &kyorux_pdk::LogFields) {
        let Some(ai) = fields
            .fields
            .get("ai")
            .and_then(serde_json::Value::as_object)
        else {
            return;
        };
        let shard = SHARD.with(|index| index % self.series.len());
        for metrics in ai.values() {
            let meta = &metrics["meta"];
            let cache = &metrics["cache"];
            let usage = &metrics["usage"];
            let labels = [
                &meta["provider_name"],
                &meta["request_model"],
                &cache["cache_status"],
                &cache["vector_db"],
                &cache["embeddings_provider"],
                &cache["embeddings_model"],
            ]
            .map(|v| {
                let mut label = v
                    .as_str()
                    .filter(|s| s.len() <= MAX_LABEL_BYTES)
                    .unwrap_or_default()
                    .to_owned();
                fields.redact(&mut label);
                label
            });
            self.series[shard].lock().unwrap().record(
                Labels::Ai(Box::new(labels)),
                || Sample::Ai(Box::default()),
                |sample| {
                    let Sample::Ai(series) = sample else {
                        unreachable!("AI series")
                    };
                    series.requests += 1;
                    series.cost += usage["cost"].as_f64().unwrap_or_default().max(0.0);
                    for (n, key) in series.tokens.iter_mut().zip(TOKEN_TYPES) {
                        *n = n.saturating_add(usage[key].as_u64().unwrap_or_default());
                    }
                    if let Some(ms) = meta["llm_latency"].as_u64() {
                        series.latency.observe(ms, &AI_BUCKETS);
                    }
                },
            );
        }
    }

    pub(super) fn record_stream(&self, config: &Prometheus, log: &StreamLog<'_>, route: &str) {
        let mut shard = self.stream.lock().unwrap();
        let service = log.service.unwrap_or_default();
        if config.latency {
            shard.latencies(service, route, |series| {
                series
                    .kong
                    .observe(log.gateway_time.as_millis() as u64, &KONG_BUCKETS);
                series
                    .request
                    .observe(log.elapsed.as_millis() as u64, &PROXY_BUCKETS);
            });
        }
        shard.client(
            service,
            route,
            "",
            config.status.then_some((log.status, log.proxied)),
            if config.bandwidth {
                (log.received, log.sent)
            } else {
                (0, 0)
            },
        );
    }

    /// Renders Prometheus text exposition 0.0.4. Kong exposes only node-local
    /// families when there are no active plugin configurations.
    pub fn render(&self, enabled: bool) -> String {
        let mut out = String::new();
        let mut bandwidth = String::new();
        let mut status = String::new();
        let mut gateway = String::new();
        let mut request = String::new();
        let mut upstream = String::new();
        let mut stream_status = String::new();
        let mut stream_latency = String::new();

        if enabled {
            let mut routes = Routes::new();
            let mut ai = AiMetrics::new();
            for shard in &self.series {
                shard.lock().unwrap().merge_into(&mut routes, &mut ai);
            }
            render_ai(&mut out, ai);
            for (service, routes) in routes {
                for (route, series) in routes {
                    let labels = [("service", service.as_str()), ("route", route.as_str())];
                    let latency = [labels[0], labels[1], ("workspace", "default")];
                    series.kong.render(
                        &mut gateway,
                        "kong_kong_latency_ms",
                        &latency,
                        &KONG_BUCKETS,
                    );
                    series.request.render(
                        &mut request,
                        "kong_request_latency_ms",
                        &latency,
                        &PROXY_BUCKETS,
                    );
                    series.upstream.render(
                        &mut upstream,
                        "kong_upstream_latency_ms",
                        &latency,
                        &PROXY_BUCKETS,
                    );

                    for (consumer, client) in series.clients {
                        let client_labels = [("workspace", "default"), ("consumer", &consumer)];
                        for (direction, bytes) in
                            [("egress", client.egress), ("ingress", client.ingress)]
                        {
                            if bytes > 0 {
                                sample(
                                    &mut bandwidth,
                                    "kong_bandwidth_bytes",
                                    &[
                                        labels[0],
                                        labels[1],
                                        ("direction", direction),
                                        client_labels[0],
                                        client_labels[1],
                                    ],
                                    bytes,
                                );
                            }
                        }
                        for ((code, from_service), count) in client.status {
                            let source = if from_service { "service" } else { "kong" };
                            sample(
                                &mut status,
                                "kong_http_requests_total",
                                &[
                                    labels[0],
                                    labels[1],
                                    ("code", &code.to_string()),
                                    ("source", source),
                                    client_labels[0],
                                    client_labels[1],
                                ],
                                count,
                            );
                        }
                    }
                }
            }
            let mut stream = Routes::new();
            self.stream
                .lock()
                .unwrap()
                .merge_into(&mut stream, &mut AiMetrics::new());
            for (service, routes) in stream {
                for (route, series) in routes {
                    let labels = [
                        ("service", service.as_str()),
                        ("route", route.as_str()),
                        ("workspace", "default"),
                    ];
                    series.kong.render(
                        &mut gateway,
                        "kong_kong_latency_ms",
                        &labels,
                        &KONG_BUCKETS,
                    );
                    series.request.render(
                        &mut stream_latency,
                        "kong_session_duration_ms",
                        &labels,
                        &PROXY_BUCKETS,
                    );
                    if let Some(client) = series.clients.get("") {
                        for (direction, bytes) in
                            [("egress", client.egress), ("ingress", client.ingress)]
                        {
                            if bytes > 0 {
                                sample(
                                    &mut bandwidth,
                                    "kong_bandwidth_bytes",
                                    &[labels[0], labels[1], ("direction", direction), labels[2]],
                                    bytes,
                                );
                            }
                        }
                        for (&(code, proxied), &count) in &client.status {
                            let source = if proxied { "service" } else { "kong" };
                            sample(
                                &mut stream_status,
                                "kong_stream_sessions_total",
                                &[
                                    labels[0],
                                    labels[1],
                                    ("code", &code.to_string()),
                                    ("source", source),
                                    labels[2],
                                ],
                                count,
                            );
                        }
                    }
                }
            }
        }

        family(
            &mut out,
            "kong_bandwidth_bytes",
            "counter",
            "Total bandwidth (ingress/egress) throughput in bytes",
            &bandwidth,
        );
        declaration(
            &mut out,
            "kong_datastore_reachable",
            "gauge",
            "Datastore reachable from Kong, 0 is unreachable",
        );
        // Kong's DB-less connector always succeeds.
        sample(&mut out, "kong_datastore_reachable", &[], 1);
        family(
            &mut out,
            "kong_http_requests_total",
            "counter",
            "HTTP status codes per consumer/service/route in Kong",
            &status,
        );
        family(
            &mut out,
            "kong_kong_latency_ms",
            "histogram",
            "Latency added by Kong and enabled plugins for each service/route in Kong",
            &gateway,
        );

        let node_id = self.node_id.to_string();
        let labels = [("node_id", node_id.as_str()), ("subsystem", "http")];
        let accepted = self.accepted.load(Relaxed);
        let requests = self.requests.load(Relaxed);
        declaration(
            &mut out,
            "kong_nginx_connections_total",
            "gauge",
            "Number of connections by subsystem",
        );
        for (state, value) in [
            ("accepted", accepted),
            ("active", self.active.load(Relaxed)),
            ("handled", accepted),
            ("total", requests),
        ] {
            sample(
                &mut out,
                "kong_nginx_connections_total",
                &[labels[0], labels[1], ("state", state)],
                value,
            );
        }
        declaration(
            &mut out,
            "kong_nginx_requests_total",
            "gauge",
            "Number of requests total",
        );
        sample(&mut out, "kong_nginx_requests_total", &labels, requests);
        let skipped = kyorux_pdk::skipped_wasm_logs();
        if skipped > 0 {
            declaration(
                &mut out,
                "kyorux_wasm_log_skipped_total",
                "counter",
                "Wasm log invocations skipped while all instances were busy",
            );
            sample(&mut out, "kyorux_wasm_log_skipped_total", &labels, skipped);
        }
        declaration(
            &mut out,
            "kong_node_info",
            "gauge",
            "Kong Node metadata information",
        );
        sample(
            &mut out,
            "kong_node_info",
            &[labels[0], ("version", crate::KONG_VERSION)],
            1,
        );
        family(
            &mut out,
            "kong_request_latency_ms",
            "histogram",
            "Total latency incurred during requests for each service/route in Kong",
            &request,
        );
        family(
            &mut out,
            "kong_upstream_latency_ms",
            "histogram",
            "Latency added by upstream response for each service/route in Kong",
            &upstream,
        );
        family(
            &mut out,
            "kong_stream_sessions_total",
            "counter",
            "Stream status codes per service/route in Kong",
            &stream_status,
        );
        family(
            &mut out,
            "kong_session_duration_ms",
            "histogram",
            "latency incurred in stream session for each service/route in Kong",
            &stream_latency,
        );
        out
    }
}

fn render_ai(out: &mut String, ai: AiMetrics) {
    let mut requests = String::new();
    let mut costs = String::new();
    let mut tokens = String::new();
    let mut latency = String::new();
    for (values, series) in ai {
        let [provider, model, status, db, embeddings, embedding_model] =
            values.each_ref().map(String::as_str);
        let mut labels = vec![
            ("ai_provider", provider),
            ("ai_model", model),
            ("cache_status", status),
            ("vector_db", db),
            ("embeddings_provider", embeddings),
            ("embeddings_model", embedding_model),
            ("workspace", "default"),
        ];
        sample(
            &mut requests,
            "kong_ai_llm_requests_total",
            &labels,
            series.requests,
        );
        if series.cost > 0.0 {
            sample(&mut costs, "kong_ai_llm_cost_total", &labels, series.cost);
        }
        series.latency.render(
            &mut latency,
            "kong_ai_llm_provider_latency_ms",
            &labels,
            &AI_BUCKETS,
        );
        labels.insert(6, ("token_type", ""));
        for (key, n) in TOKEN_TYPES.into_iter().zip(series.tokens) {
            if n > 0 {
                labels[6].1 = key;
                sample(&mut tokens, "kong_ai_llm_tokens_total", &labels, n);
            }
        }
    }
    family(
        out,
        "kong_ai_llm_cost_total",
        "counter",
        "AI requests cost per ai_provider/cache in Kong",
        &costs,
    );
    family(
        out,
        "kong_ai_llm_provider_latency_ms",
        "histogram",
        "LLM response Latency for each AI plugins per ai_provider in Kong",
        &latency,
    );
    family(
        out,
        "kong_ai_llm_requests_total",
        "counter",
        "AI requests total per ai_provider in Kong",
        &requests,
    );
    family(
        out,
        "kong_ai_llm_tokens_total",
        "counter",
        "AI requests cost per ai_provider/cache in Kong",
        &tokens,
    );
}

#[derive(Default)]
struct Latencies {
    kong: Histogram<{ KONG_BUCKETS.len() }>,
    upstream: Histogram<{ PROXY_BUCKETS.len() }>,
    request: Histogram<{ PROXY_BUCKETS.len() }>,
}

#[derive(Default)]
struct RouteSeries {
    kong: Histogram<{ KONG_BUCKETS.len() }>,
    upstream: Histogram<{ PROXY_BUCKETS.len() }>,
    request: Histogram<{ PROXY_BUCKETS.len() }>,
    clients: BTreeMap<String, ClientSeries>,
}

#[derive(Clone, Default)]
struct ClientSeries {
    status: BTreeMap<(u16, bool), u64>,
    ingress: u64,
    egress: u64,
}

#[derive(Clone)]
struct Histogram<const N: usize> {
    bins: [u64; N],
    count: u64,
    sum: u64,
}

impl<const N: usize> Default for Histogram<N> {
    fn default() -> Self {
        Self {
            bins: [0; N],
            count: 0,
            sum: 0,
        }
    }
}

impl<const N: usize> Histogram<N> {
    fn observe(&mut self, ms: u64, boundaries: &[u64; N]) {
        self.count += 1;
        self.sum += ms;
        let bin = boundaries.partition_point(|&boundary| boundary < ms);
        if let Some(count) = self.bins.get_mut(bin) {
            *count += 1;
        }
    }

    fn merge(&mut self, other: Self) {
        self.count += other.count;
        self.sum += other.sum;
        for (total, count) in self.bins.iter_mut().zip(other.bins) {
            *total += count;
        }
    }

    fn render(&self, out: &mut String, name: &str, labels: &[(&str, &str)], boundaries: &[u64; N]) {
        if self.count == 0 {
            return;
        }
        let bucket = format!("{name}_bucket");
        let mut cumulative = 0;
        for (boundary, count) in boundaries.iter().zip(self.bins) {
            cumulative += count;
            // Kong creates each bucket sample on its first matching observation.
            if cumulative == 0 {
                continue;
            }
            sample_labels(out, &bucket, labels);
            writeln!(out, ",le=\"{boundary}\"}} {cumulative}").unwrap();
        }
        sample_labels(out, &bucket, labels);
        writeln!(out, ",le=\"+Inf\"}} {}", self.count).unwrap();
        sample(out, &format!("{name}_count"), labels, self.count);
        sample(out, &format!("{name}_sum"), labels, self.sum);
    }
}

fn family(out: &mut String, name: &str, kind: &str, help: &str, samples: &str) {
    if !samples.is_empty() {
        declaration(out, name, kind, help);
        out.push_str(samples);
    }
}

fn declaration(out: &mut String, name: &str, kind: &str, help: &str) {
    writeln!(out, "# HELP {name} {help}\n# TYPE {name} {kind}").unwrap();
}

fn sample(out: &mut String, name: &str, labels: &[(&str, &str)], value: impl std::fmt::Display) {
    sample_labels(out, name, labels);
    if !labels.is_empty() {
        out.push('}');
    }
    writeln!(out, " {value}").unwrap();
}

fn sample_labels(out: &mut String, name: &str, labels: &[(&str, &str)]) {
    out.push_str(name);
    if !labels.is_empty() {
        let mut separator = '{';
        for (key, label) in labels {
            write!(out, "{separator}{key}=\"").unwrap();
            for ch in label.chars() {
                match ch {
                    '\\' => out.push_str("\\\\"),
                    '"' => out.push_str("\\\""),
                    '\n' => out.push_str("\\n"),
                    _ => out.push(ch),
                }
            }
            out.push('"');
            separator = ',';
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prometheus_shard_evicts_the_least_recent_route_series() {
        let mut shard = Shard::new(2 * Sample::Latencies(Box::default()).size(2));
        shard.latencies("s", "a", |_| {});
        shard.latencies("s", "b", |_| {});
        shard.latencies("s", "a", |_| {});
        shard.latencies("s", "c", |_| {});
        let mut routes = Routes::new();
        shard.merge_into(&mut routes, &mut AiMetrics::new());
        assert_eq!(
            routes["s"].keys().map(String::as_str).collect::<Vec<_>>(),
            ["a", "c"]
        );
    }
}
