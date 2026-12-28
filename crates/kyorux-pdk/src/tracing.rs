//! Request-local trace context and recorded spans for native plugins.

use std::{
    net::SocketAddr,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use serde_json::{Map, Value};

#[derive(Clone, Copy, Debug, Default)]
pub struct Instrumentation {
    pub request: bool,
    pub router: bool,
    pub balancer: bool,
    pub dns_query: bool,
    pub plugin_access: bool,
    pub plugin_header_filter: bool,
    pub sampling_rate: f64,
}

#[derive(Clone, Copy)]
pub enum SpanKind {
    Internal = 1,
    Server = 2,
    Client = 3,
}

pub struct SpanEvent {
    pub name: String,
    pub at: u64,
    pub attributes: Map<String, Value>,
}

pub struct Span {
    pub name: String,
    pub id: u64,
    pub parent: Option<u64>,
    pub kind: SpanKind,
    pub start: u64,
    pub end: u64,
    pub attributes: Map<String, Value>,
    pub events: Vec<SpanEvent>,
    pub error: bool,
}

impl Span {
    pub fn record_error(&mut self, message: impl Into<String>, at: u64) {
        self.error = true;
        self.events.push(SpanEvent {
            name: "exception".into(),
            at,
            attributes: Map::from_iter([("exception.message".into(), message.into().into())]),
        });
    }
}

pub struct UpstreamAttempt {
    pub started: u64,
    pub connected: Option<u64>,
    pub address: Option<SocketAddr>,
    pub hostname: String,
    pub status: Option<u16>,
    pub state: Option<&'static str>,
}

#[derive(Default)]
pub struct PhaseTimes {
    pub rewrite_start: Option<u64>,
    pub rewrite_end: Option<u64>,
    pub access_start: Option<u64>,
    pub access_end: Option<u64>,
    pub header_start: Option<u64>,
    pub header_end: Option<u64>,
    pub body_start: Option<u64>,
    pub body_end: Option<u64>,
    pub body_duration: u64,
}

pub struct Trace {
    pub instrumentation: Instrumentation,
    pub trace_id: u128,
    pub flags: u8,
    pub sampled: bool,
    pub formats: Map<String, Value>,
    pub spans: Vec<Span>,
    pub attempts: Vec<UpstreamAttempt>,
    pub phases: PhaseTimes,
    pub client_port: Option<u16>,
    pub request_path: String,
    pub http_version: &'static str,
    pub started_at: u64,
    pub completed_at: u64,
    /// ID reserved during propagation and linked to the final balancer attempt.
    pub balancer_id: Option<u64>,
    started: Instant,
    active: Option<usize>,
}

impl Trace {
    pub fn new(
        instrumentation: Instrumentation,
        started: Instant,
        client_port: Option<u16>,
        http_version: &'static str,
    ) -> Self {
        let unix_now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let started_at = unix_now.saturating_sub(started.elapsed()).as_nanos() as u64;
        let trace_id = new_trace_id();
        Self {
            instrumentation,
            trace_id,
            flags: 0,
            sampled: sample(trace_id, instrumentation.sampling_rate),
            formats: Map::new(),
            spans: Vec::new(),
            attempts: Vec::new(),
            phases: PhaseTimes::default(),
            client_port,
            request_path: String::new(),
            http_version,
            started_at,
            completed_at: started_at,
            balancer_id: None,
            started,
            active: None,
        }
    }

    pub fn at(&self, instant: Instant) -> u64 {
        self.started_at + instant.saturating_duration_since(self.started).as_nanos() as u64
    }

    pub fn active_span_id(&self) -> Option<u64> {
        self.active.map(|index| self.spans[index].id)
    }

    pub fn now(&self) -> u64 {
        self.at(Instant::now())
    }

    /// The caller can set attributes and then finish the span by its index.
    pub fn start(&mut self, name: impl Into<String>, kind: SpanKind, at: u64) -> usize {
        let index = self.spans.len();
        let parent = self
            .active
            .or_else(|| (!self.spans.is_empty()).then_some(0));
        self.spans.push(Span {
            name: name.into(),
            id: new_span_id(),
            parent: parent.and_then(|i| self.spans.get(i)).map(|span| span.id),
            kind,
            start: at,
            end: at,
            attributes: Map::new(),
            events: Vec::new(),
            error: false,
        });
        self.active = Some(index);
        index
    }

    pub fn finish(&mut self, index: usize, at: u64) {
        let span = &mut self.spans[index];
        span.end = at.max(span.start);
        if self.active == Some(index) {
            let parent = span.parent;
            self.active = parent.and_then(|id| self.spans.iter().position(|span| span.id == id));
        }
    }

    pub fn start_plugin(&mut self, phase: &str, name: &str) -> usize {
        self.start(
            format!("kong.{phase}.plugin.{name}"),
            SpanKind::Internal,
            self.now(),
        )
    }

    pub fn finish_request(&mut self, status: Option<u16>, route: &str) {
        self.completed_at = self.now();
        let end = self.phases.body_end.unwrap_or(self.completed_at);
        if let Some(root) = self.spans.first_mut() {
            if let Some(status) = status {
                root.attributes
                    .insert("http.status_code".into(), status.into());
            }
            root.attributes.insert("http.route".into(), route.into());
            if self.instrumentation.request {
                self.finish(0, end);
            }
        }
        if !self.instrumentation.balancer {
            return;
        }
        let attempts = std::mem::take(&mut self.attempts);
        let count = attempts.len();
        for (i, attempt) in attempts.iter().enumerate() {
            let index = self.start("kong.balancer", SpanKind::Client, attempt.started);
            let span = &mut self.spans[index];
            span.attributes.insert("try_count".into(), (i + 1).into());
            span.attributes
                .insert("net.peer.name".into(), attempt.hostname.clone().into());
            if let Some(addr) = attempt.address {
                span.attributes
                    .insert("net.peer.ip".into(), addr.ip().to_string().into());
                span.attributes
                    .insert("net.peer.port".into(), addr.port().into());
            }
            if let Some(status) = attempt.status {
                span.attributes
                    .insert("http.status_code".into(), status.into());
                span.error = true;
            }
            let mut finish = attempt.connected.unwrap_or(end);
            if i + 1 == count
                && attempt.state.is_none()
                && let Some(id) = self.balancer_id
            {
                span.id = id;
                finish = end;
            }
            self.finish(index, finish);
        }
        self.attempts = attempts;
    }
}

pub fn new_trace_id() -> u128 {
    // Random bytes without fixed UUID version/variant bits.
    u128::from_be_bytes(random_bytes())
}

pub fn new_span_id() -> u64 {
    u64::from_be_bytes(random_bytes())
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    openssl::rand::rand_bytes(&mut bytes).expect("system random source");
    bytes
}

/// Kong reads the first eight trace ID bytes as a native-endian integer.
pub fn sample(trace_id: u128, rate: f64) -> bool {
    rate >= 1.0
        || (rate > 0.0
            && (u64::from_ne_bytes(((trace_id >> 64) as u64).to_be_bytes()) as f64)
                < rate * (u64::MAX as f64))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probability_sampler_uses_first_eight_trace_bytes() {
        assert!(sample(0x0000_0000_0000_0000_ffff_ffff_ffff_ffff, 0.5));
        assert!(!sample(0xffff_ffff_ffff_ffff_0000_0000_0000_0000, 0.5));
        assert!(sample(u128::MAX, 1.0));
        assert!(!sample(1, 0.0));
    }
    #[test]
    fn balancer_uses_the_propagated_id_for_the_final_try() {
        let mut trace = Trace::new(
            Instrumentation {
                request: true,
                balancer: true,
                ..Default::default()
            },
            Instant::now(),
            None,
            "1.1",
        );
        let at = trace.started_at;
        let root = trace.start("kong", SpanKind::Server, at);
        trace.balancer_id = Some(42);
        for (port, status, state) in [(81, Some(502), Some("failed")), (82, None, None)] {
            trace.attempts.push(UpstreamAttempt {
                started: at,
                connected: Some(at + 5),
                address: Some(([127, 0, 0, 1], port).into()),
                hostname: "service.test".into(),
                status,
                state,
            });
        }
        trace.phases.body_end = Some(at + 10);
        trace.finish_request(Some(200), "/orders");
        assert_eq!(trace.spans.len(), 3);
        assert_eq!(trace.spans[root].end, at + 10);
        let failed = &trace.spans[1];
        assert_eq!(failed.attributes["http.status_code"], 502);
        assert!(failed.error);
        assert_eq!(failed.end, at + 5);
        let final_try = &trace.spans[2];
        assert_eq!(final_try.parent, Some(trace.spans[root].id));
        assert_eq!(final_try.id, 42);
        assert_eq!(final_try.end, at + 10);
    }
}
