use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use kyorux_pdk::{
    ConfigError, Flow, HttpCtx, LogContext, PdkResult, PluginFactory, PluginInstance, PluginScope,
    PluginSupport, RevisionTasks,
    queue::BatchHandler,
    schema::{ConfigReader, validate_header_name},
    tracing::{self as trace, Span, SpanKind},
};
use opentelemetry_proto::tonic::{
    collector::{logs::v1::ExportLogsServiceRequest, trace::v1::ExportTraceServiceRequest},
    common::v1::{AnyValue, ArrayValue, InstrumentationScope, KeyValue, KeyValueList, any_value},
    logs::v1::{LogRecord, ResourceLogs, ScopeLogs},
    resource::v1::Resource,
    trace::v1::{ResourceSpans, ScopeSpans, Span as WireSpan, Status, span::Event},
};
use prost::Message;
use serde_json::{Map, Value};

use super::{
    ExportQueue, OPENTELEMETRY, Reporter,
    propagation::{Outgoing, Propagation},
};

pub struct OpenTelemetryFactory(pub uuid::Uuid);

impl OpenTelemetryFactory {
    fn build_plugin(
        &self,
        config: &Value,
        id: &str,
    ) -> Result<Arc<dyn PluginInstance>, Vec<ConfigError>> {
        let mut reader = ConfigReader::new(config);
        let logs = reader.referenceable("logs_endpoint");
        let legacy = reader.referenceable("endpoint");
        let target = reader.referenceable("traces_endpoint");
        if ["traces_endpoint", "endpoint", "logs_endpoint"]
            .iter()
            .all(|key| {
                let value = &config[key];
                value.is_null() || value == ""
            })
        {
            reader.error("@entity", "at least one of these fields must be non-empty: 'traces_endpoint', 'logs_endpoint'");
        }
        let logs = super::endpoint(&mut reader, "logs_endpoint", logs);
        let legacy_uri = super::endpoint(&mut reader, "endpoint", legacy);
        let uri = super::endpoint(&mut reader, "traces_endpoint", target).or(legacy_uri);
        let mut resource = Map::from_iter([
            ("service.name".into(), "kong".into()),
            ("service.version".into(), crate::KONG_VERSION.into()),
            ("service.instance.id".into(), self.0.to_string().into()),
        ]);
        if let Some(value) = reader.value("resource_attributes").filter(|v| !v.is_null()) {
            if let Some(attrs) = value.as_object() {
                for (key, value) in attrs {
                    if key.is_empty() || !value.as_str().is_some_and(|s| !s.is_empty()) {
                        reader.error(
                            &format!("resource_attributes.{key}"),
                            "expected nonempty string keys and values",
                        );
                    } else {
                        resource.insert(key.clone(), value.clone());
                    }
                }
            } else {
                reader.error("resource_attributes", "expected a map");
            }
        }
        let headers = read_headers(&mut reader);
        let config = super::queue_config(&mut reader, true);
        let client = super::client_config(&mut reader, 1000);
        let propagation = Propagation::parse(&mut reader, false);
        let response_header =
            super::configured_header(&mut reader, "http_response_header_for_traceid", None);
        let sampling_rate = super::fraction(&mut reader, "sampling_rate");
        let set_server_span_status_on_5xx = reader
            .bool("set_server_span_status_on_5xx", Some(false))
            .unwrap_or(false);
        reader.finish()?;
        let queue = |uri, signal| {
            let reporter = Reporter::new(
                uri,
                client.clone(),
                headers.clone(),
                "application/x-protobuf",
            )?;
            Ok::<_, Vec<ConfigError>>(ExportQueue::new(
                format!("{id}:{signal}"),
                config.clone(),
                OtlpReporter {
                    reporter,
                    resource: attributes(&resource),
                    logs: signal == "logs",
                },
            ))
        };
        Ok(Arc::new(OpenTelemetry {
            traces: uri.map(|uri| queue(uri, "traces")).transpose()?,
            logs: logs.map(|uri| queue(uri, "logs")).transpose()?,
            propagation,
            response_header,
            sampling_rate,
            set_server_span_status_on_5xx,
        }))
    }
}

impl PluginFactory for OpenTelemetryFactory {
    fn name(&self) -> &'static str {
        OPENTELEMETRY
    }
    fn version(&self) -> &'static str {
        crate::KONG_VERSION
    }
    fn priority(&self) -> i32 {
        14
    }

    fn build(
        &self,
        config: &Value,
        _: PluginScope,
    ) -> Result<Arc<dyn PluginInstance>, Vec<ConfigError>> {
        self.build_plugin(config, OPENTELEMETRY)
    }

    fn build_for_revision(
        &self,
        config: &Value,
        _: PluginScope,
        id: &str,
        protocols: &[&str],
    ) -> Result<PluginSupport, Vec<ConfigError>> {
        super::validate_protocols(protocols)?;
        self.build_plugin(config, id).map(PluginSupport::Native)
    }
}

#[derive(Clone)]
struct Propagated;

struct OpenTelemetry {
    propagation: Propagation,
    response_header: Option<HeaderName>,
    sampling_rate: Option<f64>,
    set_server_span_status_on_5xx: bool,
    traces: Option<ExportQueue>,
    logs: Option<ExportQueue>,
}

#[async_trait]
impl PluginInstance for OpenTelemetry {
    fn instrumented_phases(&self) -> kyorux_pdk::InstrumentedPhases {
        kyorux_pdk::InstrumentedPhases {
            access: self.traces.is_some(),
            header_filter: self.traces.is_some(),
        }
    }

    fn init(&self, tasks: &mut RevisionTasks) -> PdkResult<()> {
        if let Some(traces) = &self.traces {
            traces.init(tasks)?;
        }
        if let Some(logs) = &self.logs {
            logs.init(tasks)?;
            super::logs::enable();
        }
        Ok(())
    }

    async fn access(&self, ctx: &mut HttpCtx) -> PdkResult<Flow> {
        if self.traces.is_none() {
            return Ok(Flow::Continue);
        }
        let incoming = self.propagation.extract(&ctx.upstream.headers);
        let Some(trace) = ctx.trace.as_mut() else {
            return Ok(Flow::Continue);
        };
        let parent = incoming.span.or(incoming.parent);
        if let Some(id) = incoming.trace {
            trace.trace_id = id;
        }
        let rate = self
            .sampling_rate
            .unwrap_or(trace.instrumentation.sampling_rate);
        let raw_id = incoming.trace.is_some() || trace.instrumentation.request;
        let (root_id, root_parent) = if let Some(root) = trace.spans.first_mut() {
            root.parent = parent.or(root.parent);
            trace.sampled = if raw_id {
                incoming.sampled != Some(false) && trace::sample(trace.trace_id, rate)
            } else {
                incoming.sampled == Some(true)
            };
            (root.id, root.parent)
        } else {
            trace.sampled = false;
            (trace::new_span_id(), parent)
        };
        let (span, parent) = trace.balancer_id.map_or((root_id, root_parent), |id| {
            (id, trace.spans.first().map(|root| root.id))
        });
        trace.flags = incoming.w3c_flags
            | incoming
                .flags
                .as_deref()
                .and_then(|flag| flag.parse::<u8>().ok())
                .unwrap_or_default()
            | u8::from(trace.sampled);
        self.propagation.inject(
            &mut ctx.upstream,
            &mut trace.formats,
            &incoming,
            Outgoing {
                trace: trace.trace_id,
                span,
                parent,
                sampled: Some(trace.sampled),
            },
        );
        ctx.shared.insert(Propagated);
        Ok(Flow::Continue)
    }

    fn header_filter(&self, ctx: &mut HttpCtx) -> PdkResult<()> {
        if self.traces.is_some()
            && let Some(trace) = &ctx.trace
            && (!trace.spans.is_empty() || ctx.shared.get::<Propagated>().is_some())
        {
            super::response_trace_header(
                &mut ctx.response.headers,
                self.response_header.as_ref(),
                trace.trace_id,
                16,
            );
        }
        Ok(())
    }

    fn log(&self, ctx: &HttpCtx, log: &LogContext<'_>) {
        if let Some(queue) = &self.traces
            && let Some(trace) = &ctx.trace
            && trace.sampled
        {
            for (index, span) in trace.spans.iter().enumerate() {
                let status = if self.set_server_span_status_on_5xx && index == 0 {
                    log.status
                } else {
                    None
                };
                queue.enqueue(wire_span(trace.trace_id, span, status).encode_to_vec());
            }
        }
        if let Some(queue) = self.logs.as_ref().and_then(|logs| logs.queue.get()) {
            super::logs::export(ctx, queue);
        }
    }
}

impl Drop for OpenTelemetry {
    fn drop(&mut self) {
        if self
            .logs
            .as_ref()
            .is_some_and(|logs| logs.queue.get().is_some())
        {
            super::logs::disable();
        }
    }
}

fn read_headers(reader: &mut ConfigReader<'_>) -> HeaderMap {
    let mut headers = HeaderMap::new();
    if let Some(value) = reader.value("headers").filter(|v| !v.is_null()) {
        if let Some(values) = value.as_object() {
            for (name, value) in values {
                let field = format!("headers.{name}");
                let name = match validate_header_name(name).and_then(|_| {
                    HeaderName::from_bytes(name.as_bytes()).map_err(|e| e.to_string())
                }) {
                    Ok(name) => name,
                    Err(error) => {
                        reader.error(&field, error);
                        continue;
                    }
                };
                let Some(value) = value.as_str().filter(|s| !s.is_empty()) else {
                    reader.error(&field, "expected a nonempty string");
                    continue;
                };
                if let Some(value) = reader.resolve_reference(&field, value.to_owned()) {
                    if let Ok(value) = HeaderValue::from_str(&value) {
                        headers.insert(name, value);
                    } else {
                        reader.error(&field, "invalid header value");
                    }
                }
            }
        } else {
            reader.error("headers", "expected a map");
        }
    }
    headers
}

pub(super) fn attributes(map: &Map<String, Value>) -> Vec<KeyValue> {
    map.iter()
        .map(|(key, value)| KeyValue {
            key: key.clone(),
            value: Some(attribute_value(value, key == "http.status_code")),
            ..Default::default()
        })
        .collect()
}

fn attribute_value(value: &Value, integer: bool) -> AnyValue {
    use any_value::Value as Wire;
    AnyValue {
        value: match value {
            Value::String(s) => Some(Wire::StringValue(s.clone())),
            Value::Bool(b) => Some(Wire::BoolValue(*b)),
            Value::Number(n) if integer => n.as_i64().map(Wire::IntValue),
            Value::Number(n) => n.as_f64().map(Wire::DoubleValue),
            Value::Object(map) => Some(Wire::KvlistValue(KeyValueList {
                values: attributes(map),
            })),
            Value::Array(values) => Some(Wire::ArrayValue(ArrayValue {
                values: values
                    .iter()
                    .map(|value| attribute_value(value, false))
                    .collect(),
            })),
            Value::Null => None,
        },
    }
}

fn wire_span(trace_id: u128, span: &Span, status: Option<StatusCode>) -> WireSpan {
    let error = span.error
        || matches!(span.kind, SpanKind::Server)
            && status.is_some_and(|status| status.is_server_error());
    WireSpan {
        trace_id: trace_id.to_be_bytes().to_vec(),
        span_id: span.id.to_be_bytes().to_vec(),
        parent_span_id: span
            .parent
            .map(|id| id.to_be_bytes().to_vec())
            .unwrap_or_default(),
        name: span.name.clone(),
        kind: span.kind as i32,
        start_time_unix_nano: span.start,
        end_time_unix_nano: span.end,
        attributes: attributes(&span.attributes),
        events: span
            .events
            .iter()
            .map(|event| Event {
                time_unix_nano: event.at,
                name: event.name.clone(),
                attributes: attributes(&event.attributes),
                ..Default::default()
            })
            .collect(),
        status: error.then(|| Status {
            code: 2,
            message: String::new(),
        }),
        ..Default::default()
    }
}

struct OtlpReporter {
    logs: bool,
    reporter: Reporter,
    resource: Vec<KeyValue>,
}

#[async_trait]
impl BatchHandler for OtlpReporter {
    async fn send(&self, batch: &[Bytes]) -> bool {
        let resource = Some(Resource {
            attributes: self.resource.clone(),
            ..Default::default()
        });
        let scope = Some(InstrumentationScope {
            name: "kong-internal".into(),
            version: "0.1.0".into(),
            ..Default::default()
        });
        let payload = if self.logs {
            let Ok(log_records) = batch
                .iter()
                .cloned()
                .map(LogRecord::decode)
                .collect::<Result<_, _>>()
            else {
                return false;
            };
            ExportLogsServiceRequest {
                resource_logs: vec![ResourceLogs {
                    resource,
                    scope_logs: vec![ScopeLogs {
                        scope,
                        log_records,
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
            }
            .encode_to_vec()
        } else {
            let Ok(spans) = batch
                .iter()
                .cloned()
                .map(WireSpan::decode)
                .collect::<Result<_, _>>()
            else {
                return false;
            };
            ExportTraceServiceRequest {
                resource_spans: vec![ResourceSpans {
                    resource,
                    scope_spans: vec![ScopeSpans {
                        scope,
                        spans,
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
            }
            .encode_to_vec()
        };
        self.reporter
            .post(Bytes::from(payload), |status| status == StatusCode::OK)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logs_endpoint_is_optional_and_validated_like_traces() {
        let factory = OpenTelemetryFactory(uuid::Uuid::nil());
        let build = |value| factory.build_plugin(&value, "test");
        assert!(build(serde_json::json!({"logs_endpoint": "http://localhost/logs"})).is_ok());
        let errors = build(serde_json::json!({})).err().unwrap();
        assert_eq!(errors[0].path, "config.@entity");
        assert_eq!(
            errors[0].message,
            "at least one of these fields must be non-empty: 'traces_endpoint', 'logs_endpoint'"
        );
        for (value, message) in [
            (Value::from(1), "expected a string"),
            (Value::from(""), "length must be at least 1"),
            (Value::from("bad"), "missing host in url"),
            (Value::from("//host"), "missing scheme in url"),
        ] {
            let errors =
                build(serde_json::json!({"endpoint":"https://collector", "logs_endpoint":value}))
                    .err()
                    .unwrap();
            assert_eq!(errors, [ConfigError::new("config.logs_endpoint", message)]);
        }
    }

    #[test]
    fn http_status_updates_only_the_exported_server_span() {
        let mut span = Span {
            name: "kong".into(),
            id: 1,
            parent: None,
            kind: SpanKind::Server,
            start: 0,
            end: 1,
            attributes: Map::new(),
            events: Vec::new(),
            error: false,
        };
        assert!(wire_span(1, &span, None).status.is_none());
        assert!(
            wire_span(1, &span, Some(StatusCode::NOT_FOUND))
                .status
                .is_none()
        );
        let unavailable = Some(StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(wire_span(1, &span, unavailable).status.unwrap().code, 2);
        assert!(!span.error);
        span.kind = SpanKind::Internal;
        assert!(wire_span(1, &span, unavailable).status.is_none());
        span.error = true;
        assert_eq!(wire_span(1, &span, None).status.unwrap().code, 2);
    }
}
