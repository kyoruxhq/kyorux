//! Native HTTP-subsystem log sinks.
mod metrics;
mod network;
mod transport;
use async_trait::async_trait;
use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::{Bytes, BytesMut};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Uri, header};
use kyorux_pdk::{
    ConfigError, HttpCtx, LogContext, PdkError, PdkResult, PluginFactory, PluginInstance,
    PluginScope, RevisionTasks,
    client::{ClientConfig, HttpClient},
    queue::{BatchHandler, BatchQueue, QueueConfig},
    schema::{ConfigReader, ERR_REQUIRED, validate_header_name},
};
use serde_json::Value;
use std::{
    collections::HashMap,
    fs::{File, OpenOptions},
    io::Write,
    os::unix::fs::OpenOptionsExt,
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};

pub fn factories(dicts: &Arc<kyorux_pdk::SharedDicts>) -> [Arc<dyn PluginFactory>; 8] {
    use network::Sender::*;
    [
        Arc::new(FileLog::default()),
        Arc::new(HttpLog),
        Arc::new(Tcp),
        Arc::new(Udp),
        Arc::new(Syslog),
        Arc::new(Loggly),
        Arc::new(Statsd(dicts.clone())),
        Arc::new(Datadog),
    ]
}

struct Logger {
    key: String,
    config: QueueConfig,
    handler: Arc<dyn BatchHandler>,
    queue: OnceLock<BatchQueue>,
}

impl PluginInstance for Logger {
    fn init(&self, tasks: &mut RevisionTasks) -> PdkResult<()> {
        self.queue
            .set(tasks.queue(self.key.clone(), self.config.clone(), self.handler.clone()))
            .map_err(|_| PdkError::Internal("log plugin already initialized".into()))
    }
    fn needs_log_serialization(&self) -> bool {
        true
    }
    fn log(&self, ctx: &HttpCtx, log: &LogContext<'_>) {
        let mut data = Vec::with_capacity(2048);
        log.write_json(ctx, &mut data);
        self.enqueue(Bytes::from(data));
    }

    fn stream_log(&self, log: &kyorux_pdk::StreamLog<'_>) {
        if let Some(serialized) = log.serialized {
            self.enqueue(Bytes::from(serialized.to_string()));
        }
    }
}

impl Logger {
    fn enqueue(&self, data: Bytes) {
        self.queue.get().expect("initialized logger").enqueue(data);
    }
}

fn reader(config: &Value) -> ConfigReader<'_> {
    let mut r = ConfigReader::new(config);
    if r.value("custom_fields_by_lua")
        .is_some_and(|v| !v.is_null() && !v.as_object().is_some_and(|m| m.is_empty()))
    {
        r.error("custom_fields_by_lua", "Lua expressions are not supported");
    }
    r
}

type Descriptor = Arc<Mutex<Option<File>>>;

#[derive(Default)]
struct FileLog(Mutex<HashMap<String, Descriptor>>);

impl PluginFactory for FileLog {
    fn name(&self) -> &'static str {
        "file-log"
    }
    fn version(&self) -> &'static str {
        kyorux_plugins::KONG_VERSION
    }
    fn priority(&self) -> i32 {
        9
    }
    fn build(
        &self,
        config: &Value,
        _: PluginScope,
    ) -> Result<Arc<dyn PluginInstance>, Vec<ConfigError>> {
        let mut r = reader(config);
        let path = r.opt_string("path");
        match &path {
            None => r.error("path", ERR_REQUIRED),
            Some(s)
                if s.len() < 2 || s.trim() != s || s.contains(['*', '&', '%', '\\', '`', '\0']) =>
            {
                r.error("path", "not a valid filename")
            }
            _ => (),
        }
        let reopen = r.bool("reopen", Some(false)).unwrap();
        r.finish()?;
        let path = path.unwrap();
        let fd = self
            .0
            .lock()
            .unwrap()
            .entry(path.clone())
            .or_default()
            .clone();
        Ok(Arc::new(Logger {
            key: format!("file-log:{path}:{reopen}"),
            handler: Arc::new(FileSink { path, reopen, fd }),
            config: QueueConfig {
                max_retry_time: None,
                ..Default::default()
            },
            queue: OnceLock::new(),
        }))
    }
}

#[derive(Clone)]
struct FileSink {
    path: String,
    reopen: bool,
    fd: Descriptor,
}

impl FileSink {
    fn append(&self, line: &[u8]) -> std::io::Result<()> {
        let mut fd = self.fd.lock().unwrap();
        if self.reopen {
            *fd = None;
        }
        if fd.is_none() {
            *fd = Some(
                OpenOptions::new()
                    .append(true)
                    .create(true)
                    .mode(0o644)
                    .open(&self.path)?,
            );
        }
        fd.as_mut().unwrap().write_all(line)
    }
}

#[async_trait]
impl BatchHandler for FileSink {
    async fn send(&self, batch: &[Bytes]) -> bool {
        let sink = self.clone();
        let mut line = Vec::with_capacity(batch[0].len() + 1);
        line.extend_from_slice(&batch[0]);
        line.push(b'\n');
        match tokio::task::spawn_blocking(move || sink.append(&line)).await {
            Ok(Ok(())) => true,
            result => {
                tracing::error!(path = %self.path, ?result, "file-log append failed");
                false
            }
        }
    }
}

struct HttpLog;
struct HttpSink {
    endpoint: Uri,
    method: Method,
    headers: HeaderMap,
    array: bool,
    client: HttpClient,
}

fn endpoint(s: &str) -> Option<(Uri, Option<HeaderValue>)> {
    let (scheme, rest) = s.split_once("://")?;
    let default_port = match scheme {
        "http" => 80,
        "https" => 443,
        _ => return None,
    };
    // LuaSocket passes path alone to resty.http, excluding params and query.
    let rest = rest.split(['?', '#']).next()?;
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    let (authority, auth) = if let Some((info, host)) = authority.rsplit_once('@') {
        (
            host,
            Some(HeaderValue::from_str(&format!("Basic {}", STANDARD.encode(info))).ok()?),
        )
    } else {
        (authority, None)
    };
    let a: http::uri::Authority = authority.parse().ok()?;
    if a.host().is_empty()
        || authority.contains('@')
        || (a.host() != authority && a.port_u16().is_none())
        || a.port_u16() == Some(0)
    {
        return None;
    }
    let host = if a.port_u16() == Some(default_port) {
        a.host()
    } else {
        authority
    };
    let path = path.split(';').next()?;
    Some((format!("{scheme}://{host}/{path}").parse().ok()?, auth))
}

fn read_headers(r: &mut ConfigReader<'_>, auth: Option<HeaderValue>) -> HeaderMap {
    let mut headers = HeaderMap::new();
    if let Some(mut value) = auth {
        value.set_sensitive(true);
        headers.insert(header::AUTHORIZATION, value);
    }
    let Some(value) = r.value("headers").filter(|v| !v.is_null()) else {
        return headers;
    };
    let Some(map) = value.as_object() else {
        r.error("headers", "expected a map");
        return headers;
    };
    for (name, value) in map {
        if let Err(e) = validate_header_name(name) {
            r.error("headers", e);
            continue;
        }
        if let Some(reserved) = [
            "Host",
            "Content-Type",
            "Content-Length",
            "Transfer-Encoding",
        ]
        .iter()
        .find(|h| name.eq_ignore_ascii_case(h))
        {
            r.error("headers", format!("cannot contain '{reserved}' header"));
            continue;
        }
        let Ok(name) = HeaderName::from_bytes(name.as_bytes()) else {
            r.error("headers", "invalid header name");
            continue;
        };
        if name == header::AUTHORIZATION && headers.contains_key(&name) {
            r.error("","specifying both an 'Authorization' header and user info in 'http_endpoint' is not allowed");
            continue;
        }
        let Some(s) = value.as_str() else {
            r.error("headers", "expected a string");
            continue;
        };
        let Some(s) = r.resolve_reference(&format!("headers.{name}"), s.to_owned()) else {
            continue;
        };
        if s.is_empty() {
            r.error("headers", "length must be at least 1");
        } else if let Ok(mut v) = HeaderValue::from_str(&s) {
            v.set_sensitive(true);
            headers.append(name, v);
        } else {
            r.error("headers", "invalid header value");
        }
    }
    headers
}

fn duration(r: &mut ConfigReader<'_>, name: &'static str, default: f64) -> Duration {
    Duration::try_from_secs_f64(r.opt_number(name).unwrap_or(default) / 1000.).unwrap_or_else(
        |_| {
            r.error(name, "invalid timeout");
            Duration::ZERO
        },
    )
}

fn read_queue(r: &mut ConfigReader<'_>, plugin: &str) -> (QueueConfig, Option<i64>) {
    let mut q =
        QueueConfig::parse(r.value("queue").unwrap_or(&Value::Null)).unwrap_or_else(|errors| {
            for e in errors {
                r.error(&e.path.replacen("config", "queue", 1), e.message);
            }
            Default::default()
        });
    let mut integer = |name| {
        r.value(name).filter(|v| !v.is_null()).and_then(|v| {
            if v.as_i64().is_none() {
                r.error(name, "expected an integer");
            }
            v.as_i64()
        })
    };
    let retry = integer("retry_count");
    let size = integer("queue_size");
    if retry.is_some_and(|v| v != 10) {
        tracing::warn!(plugin, "retry_count is obsolete, use queue.max_retry_time");
    }
    if let Some(n) = size.filter(|&n| n != 1) {
        if n < 1 {
            r.error("queue_size", "expected a positive integer");
        } else {
            tracing::warn!(plugin, "queue_size is deprecated");
            q.max_batch_size = n as usize;
        }
    }
    if let Some(n) = r.opt_number("flush_timeout").filter(|&n| n != 2.) {
        if let Ok(t) = Duration::try_from_secs_f64(n) {
            tracing::warn!(plugin, "flush_timeout is deprecated");
            q.max_coalescing_delay = t;
        } else {
            r.error("flush_timeout", "invalid duration");
        }
    }
    (q, retry)
}

fn header_digest(headers: &HeaderMap) -> String {
    let mut names: Vec<_> = headers.keys().map(HeaderName::as_str).collect();
    names.sort_unstable();
    let fields: Vec<_> = names
        .into_iter()
        .map(|name| {
            let values: Vec<_> = headers
                .get_all(name)
                .iter()
                .map(HeaderValue::as_bytes)
                .collect();
            (name, values)
        })
        .collect();
    let encoded = serde_json::to_vec(&fields).expect("HTTP headers are serializable");
    STANDARD.encode(openssl::sha::sha256(&encoded))
}

impl PluginFactory for HttpLog {
    fn name(&self) -> &'static str {
        "http-log"
    }
    fn version(&self) -> &'static str {
        kyorux_plugins::KONG_VERSION
    }
    fn priority(&self) -> i32 {
        12
    }
    fn build(
        &self,
        config: &Value,
        _: PluginScope,
    ) -> Result<Arc<dyn PluginInstance>, Vec<ConfigError>> {
        self.build_logger(config)
            .map(|logger| Arc::new(logger) as Arc<dyn PluginInstance>)
    }
}

impl HttpLog {
    fn build_logger(&self, config: &Value) -> Result<Logger, Vec<ConfigError>> {
        let mut r = reader(config);
        let url = r.referenceable("http_endpoint");
        let parsed = url.as_deref().and_then(endpoint);
        if parsed.is_none() {
            r.error(
                "http_endpoint",
                if url.is_none() {
                    ERR_REQUIRED
                } else {
                    "expected an HTTP or HTTPS URL"
                },
            );
        }
        let method = r.string("method", "POST");
        if !matches!(method.as_str(), "POST" | "PUT" | "PATCH") {
            r.error("method", "expected one of: POST, PUT, PATCH");
        }
        let content = r.string("content_type", "application/json");
        if !matches!(
            content.as_str(),
            "application/json" | "application/json; charset=utf-8"
        ) {
            r.error(
                "content_type",
                "expected one of: application/json, application/json; charset=utf-8",
            );
        }
        let timeout = duration(&mut r, "timeout", 10000.);
        let keepalive = duration(&mut r, "keepalive", 60000.);
        let verify = r.bool("ssl_verify", Some(false)).unwrap();
        if verify
            && parsed
                .as_ref()
                .is_some_and(|(uri, _)| uri.scheme_str() != Some("https"))
        {
            r.error("ssl_verify", "requires an HTTPS http_endpoint");
        }
        let mut headers = read_headers(&mut r, parsed.as_ref().and_then(|(_, v)| v.clone()));
        let (config, retry) = read_queue(&mut r, self.name());
        r.finish()?;
        let (endpoint, _) = parsed.unwrap();
        headers.insert(header::CONTENT_TYPE, content.parse().unwrap());
        let client = HttpClient::new(ClientConfig {
            timeout,
            connect_timeout: timeout,
            keepalive,
            verify,
            ..Default::default()
        })
        .map_err(|e| vec![ConfigError::new("config.http_endpoint", e.to_string())])?;
        Ok(Logger {
            key: format!(
                "http-log:{}:{method}:{content}:{timeout:?}:{keepalive:?}:{retry:?}:{verify}:{config:?}:{}",
                STANDARD.encode(openssl::sha::sha256(
                    url.as_deref().expect("validated URL").as_bytes()
                )),
                header_digest(&headers)
            ),
            handler: Arc::new(HttpSink {
                endpoint,
                method: method.parse().unwrap(),
                headers,
                client,
                array: config.max_batch_size > 1,
            }),
            config,
            queue: OnceLock::new(),
        })
    }
}

#[async_trait]
impl BatchHandler for HttpSink {
    async fn send(&self, batch: &[Bytes]) -> bool {
        let body = if self.array || batch.len() > 1 {
            let mut out = BytesMut::new();
            for (i, entry) in batch.iter().enumerate() {
                out.extend_from_slice(if i == 0 { b"[" } else { b"," });
                out.extend_from_slice(entry);
            }
            out.extend_from_slice(b"]");
            out.freeze()
        } else {
            batch[0].clone()
        };
        let mut req = Request::new(body);
        *req.method_mut() = self.method.clone();
        *req.uri_mut() = self.endpoint.clone();
        req.headers_mut().clone_from(&self.headers);
        match self.client.request(req).await {
            Ok(res) if res.status().as_u16() < 300 => true,
            Ok(res) => {
                tracing::warn!(status = res.status().as_u16(), "http-log rejected");
                false
            }
            Err(error) => {
                tracing::warn!(%error,"http-log delivery failed");
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn https_verification_defaults_and_queue_header_isolation() {
        // Rust-only: Kong has no TLS verification setting and shares queues by endpoint.
        let build = |config| HttpLog.build_logger(&config).unwrap().key;
        let default =
            build(json!({"http_endpoint":"https://logs.test", "headers":{"Authorization":"one"}}));
        let verified = build(
            json!({"http_endpoint":"https://logs.test", "ssl_verify":true, "headers":{"authorization":"one"}}),
        );
        let unverified = build(
            json!({"http_endpoint":"https://logs.test", "ssl_verify":false, "headers":{"authorization":"one"}}),
        );
        let other_header =
            build(json!({"http_endpoint":"https://logs.test", "headers":{"authorization":"two"}}));
        assert_eq!(default, unverified);
        assert_ne!(default, verified);
        assert_ne!(default, other_header);
        assert_eq!(
            build(json!({"http_endpoint":"http://logs.test"})),
            build(json!({"http_endpoint":"http://logs.test", "ssl_verify":false}))
        );
    }

    #[test]
    fn file_schema_and_rotation() {
        let factory = FileLog::default();
        for path in ["abc*", " abc", "abc ", "a%b", "a&b", "a`b", "a\\b", "a"] {
            assert_eq!(
                factory
                    .build(&json!({"path":path}), Default::default())
                    .err()
                    .unwrap()[0]
                    .message,
                "not a valid filename"
            );
        }
        assert!(
            factory
                .build(&json!({"path":"log file"}), Default::default())
                .is_ok()
        );
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log");
        let rotated = dir.path().join("rotated");
        let mut sink = FileSink {
            path: path.display().to_string(),
            fd: Default::default(),
            reopen: false,
        };
        sink.append(b"one\n").unwrap();
        std::fs::rename(&path, &rotated).unwrap();
        sink.append(b"two\n").unwrap();
        assert_eq!(std::fs::read(rotated).unwrap(), b"one\ntwo\n");
        sink.reopen = true;
        sink.append(b"three\n").unwrap();
        assert_eq!(std::fs::read(path).unwrap(), b"three\n");
    }

    #[test]
    fn http_schema_defaults_legacy_conversion_and_rejections() {
        let minimal = json!({"http_endpoint":"https://logs.test"});
        assert!(HttpLog.build(&minimal, Default::default()).is_ok());
        assert!(
            HttpLog
                .build(
                    &json!({"http_endpoint":"https://logs.test", "ssl_verify":true}),
                    Default::default()
                )
                .is_ok()
        );
        let parsed = endpoint("https://a:b@logs.test:443?ignored").unwrap();
        assert_eq!(parsed.0, "https://logs.test/");
        assert_eq!(parsed.1.unwrap(), "Basic YTpi");
        let cfg = json!({"retry_count":23,"queue_size":46,"flush_timeout":92});
        let (q, retry) = read_queue(&mut reader(&cfg), "http-log");
        assert_eq!(retry, Some(23));
        assert_eq!(q.max_retry_time, Some(Duration::from_secs(60)));
        assert_eq!(q.max_batch_size, 46);
        assert_eq!(q.max_coalescing_delay, Duration::from_secs(92));
        for (invalid, field) in [
            (json!({"http_endpoint":"ftp://logs"}), "http_endpoint"),
            (
                json!({"http_endpoint":"http://logs", "ssl_verify":true}),
                "ssl_verify",
            ),
            (json!({"ssl_verify":"true"}), "ssl_verify"),
            (json!({"headers":{"hOst":"other"}}), "headers"),
            (json!({"headers":{"CONTENT-LENGTH":"42"}}), "headers"),
            (json!({"headers":{"content-type":"other"}}), "headers"),
            (json!({"headers":{"bad":""}}), "headers"),
            (
                json!({"http_endpoint":"http://u:p@logs","headers":{"Authorization":"other"}}),
                "",
            ),
            (
                json!({"headers":{"key":"{vault://other/key}"}}),
                "headers.key",
            ),
            (
                json!({"queue":{"max_batch_size":0}}),
                "queue.max_batch_size",
            ),
            (json!({"method":"GET"}), "method"),
            (json!({"content_type":"text/plain"}), "content_type"),
            (
                json!({"custom_fields_by_lua":{"foo":"return 1"}}),
                "custom_fields_by_lua",
            ),
            (json!({"bad":"value"}), "bad"),
        ] {
            let mut cfg = minimal.clone();
            cfg.as_object_mut()
                .unwrap()
                .extend(invalid.as_object().unwrap().clone());
            let errors = HttpLog.build(&cfg, Default::default()).err().unwrap();
            assert!(errors.iter().any(|e| e.path.ends_with(field)), "{errors:?}");
        }
    }
}
