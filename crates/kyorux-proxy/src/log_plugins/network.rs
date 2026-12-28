//! Log-phase factories and envelopes from kong/plugins/*/handler.lua.
use super::{
    metrics::Metrics,
    transport::{Pool, Target, Transport},
    *,
};
use kyorux_pdk::{PluginSupport, SharedDicts};
use std::collections::HashSet;
use time::OffsetDateTime;

pub(super) enum Sender {
    Tcp,
    Udp,
    Syslog,
    Loggly,
    Statsd(Arc<SharedDicts>),
    Datadog,
}

impl PluginFactory for Sender {
    fn name(&self) -> &'static str {
        match self {
            Self::Tcp => "tcp-log",
            Self::Udp => "udp-log",
            Self::Syslog => "syslog",
            Self::Loggly => "loggly",
            Self::Statsd(_) => "statsd",
            Self::Datadog => "datadog",
        }
    }

    fn priority(&self) -> i32 {
        match self {
            Self::Tcp => 7,
            Self::Udp => 8,
            Self::Syslog => 4,
            Self::Loggly => 6,
            Self::Statsd(_) => 11,
            Self::Datadog => 10,
        }
    }

    fn version(&self) -> &'static str {
        kyorux_plugins::KONG_VERSION
    }

    fn build_for_revision(
        &self,
        config: &Value,
        _: PluginScope,
        id: &str,
        _: &[&str],
    ) -> Result<PluginSupport, Vec<ConfigError>> {
        self.create(config, id).map(PluginSupport::Native)
    }

    fn build(
        &self,
        config: &Value,
        _: PluginScope,
    ) -> Result<Arc<dyn PluginInstance>, Vec<ConfigError>> {
        self.create(config, &uuid::Uuid::new_v4().to_string())
    }
}

impl Sender {
    fn target(&self, r: &mut ConfigReader<'_>) -> Target {
        let datadog = matches!(self, Self::Datadog);
        let (default_host, default_port) = match self {
            Self::Loggly => (Some("logs-01.loggly.com"), Some(514)),
            Self::Statsd(_) | Self::Datadog => (Some("localhost"), Some(8125)),
            _ => (None, None),
        };
        let host = if datadog && r.value("host").is_some_and(Value::is_null) {
            std::env::var("KONG_DATADOG_AGENT_HOST").ok()
        } else if datadog {
            r.referenceable("host")
        } else {
            r.opt_string("host")
        };
        let mut host = host
            .or_else(|| default_host.map(str::to_owned))
            .unwrap_or_else(|| {
                if r.value("host").is_none_or(Value::is_null) {
                    r.error("host", ERR_REQUIRED);
                }
                String::new()
            });
        if !kyorux_config::valid_plugin_host(&host) {
            if host
                .rsplit_once(':')
                .is_some_and(|(_, p)| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
            {
                r.error("host", "must not have a port");
            } else if !host.is_empty()
                || default_host.is_some()
                || r.value("host").is_some_and(Value::is_string)
            {
                if datadog && r.value("host").and_then(Value::as_str) != Some(host.as_str()) {
                    r.error("host", "invalid value");
                } else {
                    r.error("host", format!("invalid value: {host}"));
                }
            }
        } else if host.starts_with('[') {
            host = host[1..host.len() - 1].to_owned();
        } else if host.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
            host = host
                .split('.')
                .map(|s| s.parse::<u8>().unwrap().to_string())
                .collect::<Vec<_>>()
                .join(".");
        }
        let port = match r.value("port").filter(|p| !p.is_null()) {
            Some(value) => match value.as_f64() {
                Some(n) if n.fract() == 0. && (0.0..=65535.).contains(&n) => n as u16,
                Some(n) if n.fract() == 0. => {
                    r.error("port", "value should be between 0 and 65535");
                    0
                }
                _ => {
                    r.error("port", "expected an integer");
                    0
                }
            },
            None if datadog && r.value("port").is_some() => {
                match std::env::var("KONG_DATADOG_AGENT_PORT") {
                    Ok(value) => value.parse().unwrap_or_else(|_| {
                        r.error("port", "invalid KONG_DATADOG_AGENT_PORT");
                        0
                    }),
                    Err(_) => 8125,
                }
            }
            None => default_port.unwrap_or_else(|| {
                r.error("port", ERR_REQUIRED);
                0
            }),
        };
        let timeout = if matches!(self, Self::Statsd(_) | Self::Datadog) {
            Duration::from_secs(60)
        } else {
            duration(r, "timeout", 10000.)
        };
        Target {
            host,
            port,
            timeout,
        }
    }

    fn create(
        &self,
        config: &Value,
        id: &str,
    ) -> Result<Arc<dyn PluginInstance>, Vec<ConfigError>> {
        let mut queue = QueueConfig {
            concurrency_limit: -1,
            max_retry_time: None,
            ..Default::default()
        };
        let mut r = if matches!(self, Self::Statsd(_) | Self::Datadog) {
            ConfigReader::new(config)
        } else {
            reader(config)
        };
        let (transport, format) = match self {
            Self::Tcp => {
                let target = self.target(&mut r);
                let keepalive = duration(&mut r, "keepalive", 60000.);
                let tls = r.bool("tls", Some(false)).unwrap();
                let verify = r.bool("ssl_verify", Some(false)).unwrap();
                if verify && !tls {
                    r.error("ssl_verify", "requires tls=true");
                }
                let sni = r.opt_string("tls_sni");
                if sni
                    .as_ref()
                    .is_some_and(|s| s.contains('\0') || s.is_empty() || s.len() > 255)
                {
                    r.error("tls_sni", "invalid TLS server name");
                }
                (
                    Transport::Tcp(target, Pool::new(keepalive, tls, sni, verify)?),
                    Format::Json,
                )
            }
            Self::Udp => (Transport::Udp(self.target(&mut r), 0), Format::Json),
            Self::Syslog => {
                let facility = choice(&mut r, "facility", FACILITIES, Some("user")).unwrap();
                let number = match facility.as_str() {
                    "kern" => 0,
                    "user" => 1,
                    "mail" => 2,
                    "daemon" => 3,
                    "auth" => 4,
                    "syslog" => 5,
                    "lpr" => 6,
                    "news" => 7,
                    "uucp" => 8,
                    "cron" => 9,
                    "authpriv" => 10,
                    "ftp" => 11,
                    _ => 16 + facility.as_bytes()[5] - b'0',
                };
                (
                    Transport::Local,
                    Format::Syslog(Levels::read(&mut r), number),
                )
            }
            Self::Loggly => {
                let target = self.target(&mut r);
                let key = r.referenceable("key");
                if r.value("key").is_none_or(Value::is_null) {
                    r.error("key", ERR_REQUIRED);
                } else if key.as_deref() == Some("") {
                    r.error("key", "length must be at least 1");
                }
                let key = key.unwrap_or_default();
                let tags = r.string_array("tags", Some(&["kong"]), |s| {
                    if s.is_empty() {
                        Err("length must be at least 1".into())
                    } else {
                        Ok(())
                    }
                });
                let mut seen = HashSet::new();
                let tags = tags
                    .iter()
                    .filter(|s| seen.insert(*s))
                    .map(|s| format!("tag=\"{s}\""))
                    .collect::<Vec<_>>()
                    .join(" ");
                let header = format!("{} kong - - [{key}@41058 {tags}]", hostname());
                (
                    Transport::Udp(target, 0),
                    Format::Loggly(Levels::read(&mut r), header),
                )
            }
            Self::Statsd(_) | Self::Datadog => {
                let mut target = self.target(&mut r);
                queue = read_queue(&mut r, self.name()).0;
                let (dicts, tcp, size) = if let Self::Statsd(dicts) = self {
                    let size = r.opt_number("udp_packet_size").unwrap_or_default();
                    if !(0.0..=65507.).contains(&size) {
                        r.error("udp_packet_size", "value should be between 0 and 65507");
                    }
                    (
                        Some(dicts.clone()),
                        r.bool("use_tcp", Some(false)).unwrap(),
                        size as usize,
                    )
                } else {
                    (None, false, 0)
                };
                let transport = if tcp {
                    target.timeout = Duration::from_secs(1);
                    Transport::Tcp(
                        target,
                        Pool::new(Duration::from_secs(60), false, None, false)?,
                    )
                } else {
                    Transport::Udp(target, size)
                };
                (transport, Format::Metrics(Metrics::read(&mut r, dicts)))
            }
        };
        r.finish()?;
        let sink = Arc::new(Sink { transport, format });
        let logger = Logger {
            key: format!("{}:{id}", self.name()),
            config: queue,
            handler: sink.clone(),
            queue: OnceLock::new(),
        };
        Ok(Arc::new(Network { logger, sink }))
    }
}

pub(super) fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_default()
        .trim_end()
        .to_owned()
}

pub(super) fn choice(
    r: &mut ConfigReader<'_>,
    field: &'static str,
    options: &[&str],
    default: Option<&str>,
) -> Option<String> {
    if let Some(value) = r.opt_string(field) {
        if options.contains(&value.as_str()) {
            return Some(value);
        }
        r.error(field, format!("expected one of: {}", options.join(", ")));
    }
    default.map(str::to_owned)
}

const LEVELS: &[&str] = &[
    "debug", "info", "notice", "warning", "err", "crit", "alert", "emerg",
];
const FACILITIES: &[&str] = &[
    "auth", "authpriv", "cron", "daemon", "ftp", "kern", "lpr", "mail", "news", "syslog", "user",
    "uucp", "local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7",
];

struct Levels {
    threshold: u8,
    success: u8,
    client: u8,
    server: u8,
}

impl Levels {
    fn read(r: &mut ConfigReader<'_>) -> Self {
        let mut severity = |name| {
            let value = choice(r, name, LEVELS, Some("info")).unwrap();
            LEVELS.iter().rev().position(|&s| s == value).unwrap() as u8
        };
        Self {
            threshold: severity("log_level"),
            success: severity("successful_severity"),
            client: severity("client_errors_severity"),
            server: severity("server_errors_severity"),
        }
    }

    fn severity(&self, status: u16) -> Option<u8> {
        let level = match status {
            500.. => self.server,
            400.. => self.client,
            _ => self.success,
        };
        (level <= self.threshold).then_some(level)
    }
}

enum Format {
    Json,
    Syslog(Levels, u8),
    Loggly(Levels, String),
    Metrics(Metrics),
}

impl Format {
    fn header(&self, status: u16, now: OffsetDateTime) -> Option<String> {
        let (hour, min, sec) = now.to_hms();
        match self {
            Self::Syslog(levels, facility) => {
                let pri = facility * 8 + levels.severity(status)?;
                let month = now.month().to_string();
                Some(format!(
                    "<{pri}>{} {:2} {hour:02}:{min:02}:{sec:02} kong[{}]: ",
                    &month[..3],
                    now.day(),
                    std::process::id()
                ))
            }
            Self::Loggly(levels, header) => {
                let pri = 8 + levels.severity(status)?;
                Some(format!(
                    "<{pri}>1 {:04}-{:02}-{:02}T{hour:02}:{min:02}:{sec:02}Z {header} ",
                    now.year(),
                    now.month() as u8,
                    now.day()
                ))
            }
            Self::Metrics(metrics) if !metrics.allows(status) => None,
            _ => Some(String::new()),
        }
    }
}

struct Network {
    logger: Logger,
    sink: Arc<Sink>,
}

impl PluginInstance for Network {
    fn init(&self, tasks: &mut RevisionTasks) -> PdkResult<()> {
        if let Transport::Tcp(_, pool) = &self.sink.transport {
            tasks.spawn(pool.clone().expire());
        }
        self.logger.init(tasks)
    }

    fn needs_log_serialization(&self) -> bool {
        true
    }

    fn log(&self, ctx: &HttpCtx, log: &LogContext<'_>) {
        let status = log.status.map_or(0, |s| s.as_u16());
        if let Some(header) = self.sink.format.header(status, OffsetDateTime::now_utc()) {
            let mut data = header.into_bytes();
            log.write_json(ctx, &mut data);
            self.logger.enqueue(Bytes::from(data));
        }
    }

    fn stream_log(&self, log: &kyorux_pdk::StreamLog<'_>) {
        if matches!(self.sink.format, Format::Syslog(..)) || self.logger.key.starts_with("statsd:")
        {
            // The Lua senders access HTTP request/response fields that stream
            // serialization does not supply.
            tracing::debug!("HTTP log fields are unavailable for this stream log sender");
            return;
        }
        let status = if matches!(self.sink.format, Format::Loggly(..)) {
            200
        } else {
            log.status
        };
        if let Some(serialized) = log.serialized
            && let Some(header) = self.sink.format.header(status, OffsetDateTime::now_utc())
        {
            let mut data = header.into_bytes();
            serde_json::to_writer(&mut data, serialized).expect("JSON log");
            self.logger.enqueue(Bytes::from(data));
        }
    }
}

struct Sink {
    transport: Transport,
    format: Format,
}

#[async_trait]
impl BatchHandler for Sink {
    async fn send(&self, batch: &[Bytes]) -> bool {
        let mut socket = match self.transport.open().await {
            Ok(socket) => socket,
            Err(error) => {
                tracing::warn!(%error,"log socket connection failed");
                return false;
            }
        };
        for entry in batch {
            if let Format::Metrics(metrics) = &self.format {
                let message = serde_json::from_slice(entry).expect("serialized request");
                for line in metrics.lines(&message) {
                    if let Err(error) = socket.send(line.as_bytes()).await {
                        // Only connection failures trigger queue retries in the Lua loggers.
                        tracing::warn!(%error,"metric send failed");
                        if matches!(self.transport, Transport::Tcp(..)) {
                            return true;
                        }
                    }
                }
            } else if let Err(error) = socket.send(entry).await {
                tracing::warn!(%error,"log send failed");
                return false;
            }
        }
        if let Err(error) = socket.finish().await {
            tracing::warn!(%error,"log flush failed");
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn errors(plugin: &Sender, config: Value) -> Vec<ConfigError> {
        plugin
            .build(&config, PluginScope::default())
            .err()
            .unwrap_or_default()
    }

    #[test]
    fn host_port_and_sender_specific_fields() {
        for plugin in [Sender::Tcp, Sender::Udp] {
            assert_eq!(
                errors(&plugin, json!({})),
                [
                    ConfigError::new("config.host", ERR_REQUIRED),
                    ConfigError::new("config.port", ERR_REQUIRED)
                ]
            );
            for (host, port, expected) in [
                ("[::1]:80", 80, "must not have a port"),
                ("bad host", 1, "invalid value: bad host"),
                ("127.0.0.1", 65536, "value should be between 0 and 65535"),
            ] {
                assert_eq!(
                    errors(&plugin, json!({"host":host,"port":port}))[0].message,
                    expected
                );
            }
            assert!(errors(&plugin, json!({"host":"[::1]","port":514})).is_empty());
            assert_eq!(
                errors(
                    &plugin,
                    json!({"host":"localhost","port":1,"custom_fields_by_lua":{"x":"return 1"}})
                )[0]
                .path,
                "config.custom_fields_by_lua"
            );
        }
        assert_eq!(
            errors(
                &Sender::Udp,
                json!({"host":"localhost","port":1,"tls":true})
            )[0]
            .path,
            "config.tls"
        );
        assert!(
            errors(
                &Sender::Tcp,
                json!({"host":"localhost","port":514,"tls":true,"ssl_verify":true})
            )
            .is_empty()
        );
        assert_eq!(
            errors(
                &Sender::Tcp,
                json!({"host":"localhost","port":514,"ssl_verify":true})
            )[0]
            .path,
            "config.ssl_verify"
        );
        assert_eq!(errors(&Sender::Loggly, json!({}))[0].message, ERR_REQUIRED);
        assert!(errors(&Sender::Loggly, json!({"key":"abc","tags":[]})).is_empty());
        assert_eq!(
            errors(&Sender::Loggly, json!({"key":"{vault://other/key}"}))[0].path,
            "config.key"
        );
        assert_eq!(
            errors(&Sender::Syslog, json!({"facility":"unknown"}))[0].message,
            format!("expected one of: {}", FACILITIES.join(", "))
        );
        let target = Sender::Loggly.target(&mut ConfigReader::new(&Value::Null));
        assert_eq!(target.host, "logs-01.loggly.com");
        assert_eq!(target.port, 514);
        assert_eq!(target.timeout, Duration::from_secs(10));
    }

    #[test]
    fn severity_threshold_and_wire_headers() {
        let config = json!({"successful_severity":"debug","client_errors_severity":"warning",
            "server_errors_severity":"crit","log_level":"warning"});
        let levels = Levels::read(&mut ConfigReader::new(&config));
        let now = OffsetDateTime::UNIX_EPOCH;
        let format = Format::Syslog(levels, 1);
        assert_eq!(format.header(399, now), None);
        assert_eq!(
            format.header(400, now).unwrap(),
            format!("<12>Jan  1 00:00:00 kong[{}]: ", std::process::id())
        );
        assert!(format.header(500, now).unwrap().starts_with("<10>"));
        let format = Format::Loggly(
            Levels::read(&mut ConfigReader::new(&Value::Null)),
            "node kong - - [k@41058 tag=\"kong\"]".into(),
        );
        for status in [200, 401, 500] {
            assert_eq!(
                format.header(status, now).unwrap(),
                "<14>1 1970-01-01T00:00:00Z node kong - - [k@41058 tag=\"kong\"] "
            );
        }
    }

    #[test]
    fn metrics_records_and_conditional_errors() {
        let stats = Sender::Statsd(Arc::default());
        for plugin in [&stats, &Sender::Datadog] {
            assert!(errors(plugin, json!({})).is_empty());
            assert!(errors(plugin, json!({"metrics":[]})).is_empty());
            assert_eq!(
                errors(
                    plugin,
                    json!({"metrics":[{},{"name":"request_count","stat_type":"gauge"}]})
                ),
                [
                    ConfigError::new("config.metrics[0].name", ERR_REQUIRED),
                    ConfigError::new(
                        "config.metrics[0].stat_type",
                        "field required for entity check"
                    ),
                    ConfigError::new("config.metrics[1].sample_rate", ERR_REQUIRED)
                ]
            );
            assert_eq!(
                errors(
                    plugin,
                    json!({"metrics":[{"name":"latency","stat_type":"timer","unexpected":true}]})
                )[0]
                .path,
                "config.metrics[0].unexpected"
            );
            assert_eq!(
                errors(plugin, json!({"queue":{"max_batch_size":0}}))[0].path,
                "config.queue.max_batch_size"
            );
        }
        assert_eq!(
            errors(
                &stats,
                json!({"metrics":[{"name":"latency","stat_type":"distribution"}]})
            )[0]
            .message,
            "expected one of: counter, gauge, histogram, meter, set, timer"
        );
        assert_eq!(
            errors(&stats, json!({"udp_packet_size":65508}))[0].message,
            "value should be between 0 and 65507"
        );
        assert_eq!(
            errors(&stats, json!({"tag_style":"bad"}))[0].message,
            "expected one of: dogstatsd, influxdb, librato, signalfx"
        );
        assert_eq!(
            errors(
                &stats,
                json!({"allow_status_codes":["test-299","300-test","200"]})
            )
            .len(),
            3
        );
        assert_eq!(
            errors(
                &stats,
                json!({"metrics":[{"name":"latency","stat_type":"counter","sample_rate":0}]})
            )[0]
            .message,
            "value must be greater than 0"
        );
        assert!(errors(&Sender::Datadog, json!({"host":null,"port":null})).is_empty());
        assert_eq!(
            errors(
                &Sender::Datadog,
                json!({"metrics":[{"name":"latency","stat_type":"timer","tags":["T1:"]}]})
            )[0]
            .message,
            "invalid value: T1:"
        );
        assert_eq!(
            errors(
                &Sender::Datadog,
                json!({"metrics":[{"name":"latency","stat_type":"counter","sample_rate":2}]})
            )[0]
            .message,
            "value should be between 0 and 1"
        );
    }

    #[tokio::test]
    async fn statsd_batches_requests_and_packs_across_request_boundaries() {
        use kyorux_pdk::{MemoryStore, RequestInfo, ResponseSource};
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let config = json!({
            "host":"127.0.0.1","port":udp.local_addr().unwrap().port(),
            "queue_size":2,"flush_timeout":5,"udp_packet_size":512,
            "metrics":[{"name":"status_count","stat_type":"counter","sample_rate":1}]
        });
        let plugin = Sender::Statsd(Arc::default())
            .build(&config, PluginScope::default())
            .unwrap();
        let mut tasks = RevisionTasks::default();
        plugin.init(&mut tasks).unwrap();
        let mut jobs = tokio::task::JoinSet::new();
        tasks.start(&mut jobs);
        let ctx = HttpCtx::new(
            RequestInfo {
                method: Method::GET,
                scheme: "http".into(),
                host: "test".into(),
                path: "/".into(),
                raw_query: None,
                headers: HeaderMap::new(),
                client_ip: "127.0.0.1".parse().unwrap(),
            },
            Arc::new(MemoryStore::new()),
            Arc::default(),
        );
        for status in [404, 503] {
            plugin.log(
                &ctx,
                &LogContext {
                    status: Some(http::StatusCode::from_u16(status).unwrap()),
                    source: ResponseSource::Gateway,
                    route: None,
                    service: None,
                    ingress_bytes: 0,
                    egress_bytes: 0,
                    request_time: Duration::ZERO,
                    gateway_time: Duration::ZERO,
                    upstream_time: None,
                },
            );
        }
        let mut buf = [0; 512];
        let count = tokio::time::timeout(Duration::from_secs(2), udp.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            &buf[..count],
            b"kong.global.unmatched.status.404:1|c\nkong.global.unmatched.status.503:1|c"
        );
    }
}
