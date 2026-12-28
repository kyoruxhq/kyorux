//! Native HTTP tracing exporters and shared propagation.

pub mod logs;
mod otlp;
mod propagation;
mod zipkin;

use std::{
    sync::{Arc, OnceLock},
    time::Duration,
};

use bytes::Bytes;
use http::{HeaderMap, HeaderName, Method, Request, Uri, header};
use kyorux_pdk::{
    ConfigError, PdkError, PdkResult, RevisionTasks,
    client::{ClientConfig, HttpClient},
    queue::{BatchQueue, QueueConfig},
    schema::ConfigReader,
};
use serde_json::Value;

pub use otlp::OpenTelemetryFactory;
pub use zipkin::ZipkinFactory;

pub const OPENTELEMETRY: &str = "opentelemetry";
pub const ZIPKIN: &str = "zipkin";

fn nested(reader: &mut ConfigReader<'_>, field: &str, result: Result<(), Vec<ConfigError>>) {
    if let Err(errors) = result {
        for error in errors {
            reader.error(&error.path.replacen("config", field, 1), error.message);
        }
    }
}

fn fraction(reader: &mut ConfigReader<'_>, name: &'static str) -> Option<f64> {
    let rate = reader.opt_number(name)?;
    if !(0.0..=1.0).contains(&rate) {
        reader.error(name, "value must be between 0 and 1");
    }
    Some(rate)
}

fn integer(reader: &mut ConfigReader<'_>, name: &'static str, min: u64, max: u64) -> Option<u64> {
    let value = reader.value(name).filter(|v| !v.is_null())?;
    if let Some(n) = value.as_u64().filter(|n| (min..=max).contains(n)) {
        return Some(n);
    }
    reader.error(name, format!("expected an integer between {min} and {max}"));
    None
}

fn configured_header(
    reader: &mut ConfigReader<'_>,
    field: &'static str,
    default: Option<&str>,
) -> Option<HeaderName> {
    let name = reader
        .opt_string(field)
        .or_else(|| default.map(str::to_owned))?;
    HeaderName::from_bytes(name.as_bytes())
        .map_err(|e| reader.error(field, e.to_string()))
        .ok()
}

fn response_trace_header(
    headers: &mut HeaderMap,
    name: Option<&HeaderName>,
    trace: u128,
    width: usize,
) {
    if let Some(name) = name {
        let id = format!("{trace:0width$x}", width = width * 2);
        headers.append(name, id.parse().expect("hex trace ID"));
    }
}

fn endpoint(
    reader: &mut ConfigReader<'_>,
    field: &'static str,
    value: Option<String>,
) -> Option<Uri> {
    let value = value?;
    match value.parse::<Uri>() {
        Ok(uri)
            if matches!(uri.scheme_str(), Some("http" | "https"))
                && uri.authority().is_some_and(|authority| {
                    let host = authority.host();
                    !host.is_empty()
                        && !authority.as_str().contains('@')
                        && (authority.as_str() == host
                            || authority.port_u16().is_some_and(|p| p > 0))
                }) =>
        {
            Some(uri)
        }
        _ => {
            let error = if value.is_empty() {
                "length must be at least 1"
            } else if value.starts_with("//") {
                "missing scheme in url"
            } else if value
                .split_once("://")
                .is_none_or(|(_, rest)| rest.is_empty() || rest.starts_with('/'))
            {
                "missing host in url"
            } else {
                "expected an absolute HTTP or HTTPS URL"
            };
            reader.error(field, error);
            None
        }
    }
}

fn queue_config(reader: &mut ConfigReader<'_>, otel: bool) -> QueueConfig {
    let value = reader.value("queue").unwrap_or(&Value::Null);
    let mut config = match QueueConfig::parse(value) {
        Ok(config) => config,
        Err(errors) => {
            nested(reader, "queue", Err(errors));
            QueueConfig::default()
        }
    };
    if otel {
        // Kong applies the plugin-level default only when the queue record is absent.
        if value.is_null() {
            config.max_batch_size = 200;
        }
        if let Some(count) = integer(reader, "batch_span_count", 1, 1_000_000).filter(|&n| n != 200)
        {
            tracing::warn!(
                "config.batch_span_count is deprecated, use config.queue.max_batch_size"
            );
            config.max_batch_size = count as usize;
        }
        if let Some(delay) = integer(reader, "batch_flush_delay", 0, 3600).filter(|&n| n != 3) {
            tracing::warn!(
                "config.batch_flush_delay is deprecated, use config.queue.max_coalescing_delay"
            );
            config.max_coalescing_delay = Duration::from_secs(delay);
        }
    }
    config
}

fn client_config(reader: &mut ConfigReader<'_>, connect_default: u64) -> ClientConfig {
    let mut timeout = |name, default| {
        Duration::from_millis(integer(reader, name, 0, i32::MAX as u64 - 1).unwrap_or(default))
    };
    let connect_timeout = timeout("connect_timeout", connect_default);
    let send_timeout = timeout("send_timeout", 5000);
    let read_timeout = timeout("read_timeout", 5000);
    ClientConfig {
        connect_timeout,
        timeout: connect_timeout + send_timeout + read_timeout,
        ..Default::default()
    }
}

struct Reporter {
    uri: Uri,
    client: HttpClient,
    headers: HeaderMap,
}

impl Reporter {
    fn new(
        uri: Uri,
        config: ClientConfig,
        mut headers: HeaderMap,
        content_type: &'static str,
    ) -> Result<Self, Vec<ConfigError>> {
        headers
            .entry(header::CONTENT_TYPE)
            .or_insert(content_type.parse().expect("static media type"));
        let client =
            HttpClient::new(config).map_err(|e| vec![ConfigError::new("config", e.to_string())])?;
        Ok(Self {
            uri,
            client,
            headers,
        })
    }

    async fn post(&self, payload: Bytes, accepted: impl FnOnce(http::StatusCode) -> bool) -> bool {
        let mut request = Request::new(payload);
        *request.uri_mut() = self.uri.clone();
        *request.method_mut() = Method::POST;
        *request.headers_mut() = self.headers.clone();
        match self.client.request(request).await {
            Ok(response) if accepted(response.status()) => true,
            Ok(response) => {
                tracing::warn!(status = %response.status(), "trace collector rejected batch");
                false
            }
            Err(error) => {
                tracing::warn!(%error, "trace collector request failed");
                false
            }
        }
    }
}

struct ExportQueue {
    name: String,
    config: QueueConfig,
    handler: Arc<dyn kyorux_pdk::queue::BatchHandler>,
    queue: OnceLock<BatchQueue>,
}

impl ExportQueue {
    fn new(
        name: String,
        config: QueueConfig,
        handler: impl kyorux_pdk::queue::BatchHandler + 'static,
    ) -> Self {
        Self {
            name,
            config,
            handler: Arc::new(handler),
            queue: OnceLock::new(),
        }
    }

    fn init(&self, tasks: &mut RevisionTasks) -> PdkResult<()> {
        self.queue
            .set(tasks.queue(self.name.clone(), self.config.clone(), self.handler.clone()))
            .map_err(|_| PdkError::Internal("trace queue already initialized".into()))
    }

    fn enqueue(&self, span: Vec<u8>) {
        if let Some(queue) = self.queue.get() {
            queue.enqueue(Bytes::from(span));
        }
    }
}

fn validate_protocols(protocols: &[&str]) -> Result<(), Vec<ConfigError>> {
    let errors: Vec<_> = protocols
        .iter()
        .filter(|&&protocol| !matches!(protocol, "http" | "https" | "grpc" | "grpcs"))
        .map(|protocol| {
            ConfigError::new(
                "protocols",
                format!("tracing protocol {protocol} is not supported"),
            )
        })
        .collect();
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}
