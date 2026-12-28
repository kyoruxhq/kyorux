//! The node access and diagnostic logs, separate from plugin log delivery.

mod format;
mod writer;

use std::fmt::Write;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use async_trait::async_trait;
use http::StatusCode;
use pingora_core::protocols::http::ServerSession;
use pingora_core::server::ShutdownWatch;
use pingora_core::services::{ServiceReadyNotifier, background::BackgroundService};
use uuid::Uuid;

pub use format::{Format, directive_words};
pub use writer::Sink;
use writer::{Destination, Rotation};

#[derive(Clone, Copy)]
pub enum ListenerLog {
    Proxy,
    Stream,
    Admin,
    Status,
}

impl ListenerLog {
    pub const ALL: [Self; 4] = [Self::Proxy, Self::Stream, Self::Admin, Self::Status];

    pub const fn properties(self) -> (&'static str, &'static str) {
        match self {
            Self::Proxy => ("proxy_access_log", "proxy_error_log"),
            Self::Stream => ("proxy_stream_access_log", "proxy_stream_error_log"),
            Self::Admin => ("admin_access_log", "admin_error_log"),
            Self::Status => ("status_access_log", "status_error_log"),
        }
    }

    pub(crate) fn handshake_error(
        self,
        peer: Option<pingora_core::protocols::l4::socket::SocketAddr>,
        error: Option<Box<pingora_error::Error>>,
    ) {
        macro_rules! log {
            ($target:literal) => {
                match error {
                    Some(error) => {
                        tracing::error!(target: $target, ?peer, %error, "Downstream handshake error")
                    }
                    None => tracing::error!(target: $target, ?peer, "Downstream handshake timeout"),
                }
            };
        }
        match self {
            Self::Admin => log!("kyorux::node_log::admin"),
            Self::Status => log!("kyorux::node_log::status"),
            _ => log!("kyorux::node_log::proxy"),
        }
    }

    pub(crate) fn proxy_protocol_error(self) {
        match self {
            Self::Admin => {
                tracing::error!(target: "kyorux::node_log::admin", "failed to read PROXY header")
            }
            Self::Status => {
                tracing::error!(target: "kyorux::node_log::status", "failed to read PROXY header")
            }
            _ => tracing::error!(target: "kyorux::node_log::proxy", "failed to read PROXY header"),
        }
    }
}

#[derive(Default)]
pub struct LogConfig {
    access: Option<(Destination, Format)>,
    error: Option<Destination>,
}

impl LogConfig {
    pub fn parse(
        prefix: &Path,
        kind: ListenerLog,
        access: &str,
        error: &str,
        query: bool,
        custom: &std::collections::HashMap<String, Format>,
    ) -> Result<Self> {
        let (access_key, error_key) = kind.properties();
        let access = (|| {
            let words = directive_words(access)?;
            if words == ["off"] {
                return Ok(None);
            }
            let (path, name) = match words.as_slice() {
                [path] => (path, None),
                [path, name] if path != "off" => (path, Some(name.as_str())),
                _ => anyhow::bail!("expected a path, an optional format name, or off"),
            };
            anyhow::ensure!(
                !path.is_empty() && !path.contains('$'),
                "expected a static log path"
            );
            let format = Format::for_listener(kind, name, query, custom)?;
            Ok::<_, anyhow::Error>(Some((Destination::parse(prefix, path), format)))
        })()
        .with_context(|| access_key)?;
        let error = (|| {
            let words = directive_words(error)?;
            match words.as_slice() {
                [off] if off == "off" => Ok(None),
                [stderr] if stderr == "stderr" => Ok(Some(Destination::Stderr)),
                [path] if !path.is_empty() && !path.contains('$') => {
                    Ok(Some(Destination::parse(prefix, path)))
                }
                _ => anyhow::bail!("expected a path or off"),
            }
        })()
        .with_context(|| error_key)?;
        Ok(Self { access, error })
    }
}

#[derive(Clone, Default)]
pub struct Logs {
    access: [AccessLog; 4],
    errors: [Sink; 4],
    rotation: Arc<Rotation>,
}

impl Logs {
    pub fn open(config: [LogConfig; 4], active: [bool; 4], workers: usize) -> Result<Self> {
        let _ = time::util::refresh_tz();
        let mut logs = Self::default();
        for (index, settings) in config.into_iter().enumerate() {
            let kind = ListenerLog::ALL[index];
            let (access_key, error_key) = kind.properties();
            let workers =
                if active[index] && matches!(kind, ListenerLog::Proxy | ListenerLog::Stream) {
                    workers.max(1)
                } else {
                    1
                };
            if active[index]
                && let Some((destination, format)) = settings.access
            {
                logs.access[index] = AccessLog {
                    sink: Sink::open(destination, logs.rotation.clone(), workers)
                        .with_context(|| access_key)?,
                    format: Some(format),
                };
            }
            // nginx also uses proxy_error_log as its main error log.
            if (active[index] || matches!(kind, ListenerLog::Proxy))
                && let Some(destination) = settings.error
            {
                logs.errors[index] = Sink::open(destination, logs.rotation.clone(), workers)
                    .with_context(|| error_key)?;
            }
        }
        Ok(logs)
    }

    pub(crate) fn access(&self, listener: ListenerLog) -> AccessLog {
        self.access[listener as usize].clone()
    }

    pub fn error(&self, listener: ListenerLog) -> &Sink {
        &self.errors[listener as usize]
    }

    pub(crate) fn reopen_service(&self) -> ReopenLogs {
        ReopenLogs(self.rotation.clone())
    }

    pub(crate) fn render_dropped(&self, out: &mut String) {
        let mut header = false;
        for (index, kind) in ListenerLog::ALL.into_iter().enumerate() {
            let (access, error) = kind.properties();
            for (property, sink) in [
                (access, &self.access[index].sink),
                (error, &self.errors[index]),
            ] {
                let dropped = sink.dropped();
                if dropped == 0 {
                    continue;
                }
                if !header {
                    out.push_str("# HELP kyorux_node_log_dropped_total Node log records dropped by the writer or queue\n# TYPE kyorux_node_log_dropped_total counter\n");
                    header = true;
                }
                let _ = writeln!(
                    out,
                    "kyorux_node_log_dropped_total{{log=\"{property}\"}} {dropped}"
                );
            }
        }
    }

    pub(crate) fn flush(&self) {
        let until = Instant::now() + Duration::from_secs(1);
        for sink in self.access.iter().map(|log| &log.sink).chain(&self.errors) {
            sink.flush(until);
        }
    }
}

pub(crate) struct ReopenLogs(Arc<Rotation>);

#[async_trait]
impl BackgroundService for ReopenLogs {
    async fn start_with_ready_notifier(
        &self,
        mut shutdown: ShutdownWatch,
        ready: ServiceReadyNotifier,
    ) {
        let mut signal =
            match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::user_defined1()) {
                Ok(signal) => signal,
                Err(error) => {
                    tracing::error!(%error, "could not register SIGUSR1 for log reopening");
                    return;
                }
            };
        ready.notify_ready();
        loop {
            tokio::select! {
                _ = signal.recv() => self.0.reopen(),
                _ = shutdown.changed() => break,
            }
        }
    }
}

#[derive(Clone, Default)]
pub(crate) struct AccessLog {
    format: Option<Format>,
    sink: Sink,
}

impl AccessLog {
    pub(crate) fn enabled(&self) -> bool {
        self.format.is_some()
    }

    pub(crate) fn http(&self, record: HttpRecord<'_>) {
        if let Some(format) = &self.format {
            self.sink.submit(format.http(record));
        }
    }

    pub(crate) fn stream(&self, record: StreamRecord) {
        if let Some(format) = &self.format {
            self.sink.submit(format.stream(record));
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct HttpRecord<'a> {
    pub session: &'a ServerSession,
    pub log_fields: Option<&'a kyorux_pdk::LogFields>,
    pub client: Option<IpAddr>,
    pub status: StatusCode,
    pub body_bytes: usize,
    pub kong_id: Option<Uuid>,
    pub admin_route: Option<&'static str>,
    pub error_page: bool,
    pub elapsed: Duration,
    pub upstream: Option<std::net::SocketAddr>,
    pub upstream_status: Option<u16>,
    pub upstream_elapsed: Option<Duration>,
    pub upstream_connect: Option<Duration>,
    pub upstream_header: Option<Duration>,
}

pub(crate) struct StreamRecord {
    pub client: IpAddr,
    pub udp: bool,
    pub status: u16,
    pub sent: u64,
    pub received: u64,
    pub elapsed: Duration,
    pub upstream: Option<std::net::SocketAddr>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[ignore = "manual access-log formatting and enqueue benchmark"]
    async fn access_log_overhead() {
        use std::{collections::HashMap, hint::black_box};

        use kyorux_test_support::listen_tcp_async;
        use pingora_core::protocols::l4::stream::Stream;
        use tokio::{io::AsyncWriteExt, net::TcpStream};

        let listener = listen_tcp_async("127.0.0.1");
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (socket, peer) = listener.accept().await.unwrap();
        client.write_all(b"GET /logged?query=hidden HTTP/1.1\r\nHost: localhost\r\nUser-Agent: logging-bench\r\n\r\n").await.unwrap();
        let mut session = ServerSession::new_http1(Box::new(Stream::from(socket)));
        assert!(session.read_request().await.unwrap());

        let file = tempfile::NamedTempFile::new().unwrap();
        let config = LogConfig::parse(
            Path::new("."),
            ListenerLog::Proxy,
            file.path().to_str().unwrap(),
            "off",
            false,
            &HashMap::new(),
        )
        .unwrap();
        let logs = Logs::open(
            [
                config,
                LogConfig::default(),
                LogConfig::default(),
                LogConfig::default(),
            ],
            [true, false, false, false],
            1,
        )
        .unwrap();
        let on = logs.access(ListenerLog::Proxy);
        let off = AccessLog::default();
        let record = HttpRecord {
            session: &session,
            log_fields: None,
            client: Some(peer.ip()),
            status: StatusCode::NO_CONTENT,
            body_bytes: 0,
            kong_id: Some(Uuid::new_v4()),
            admin_route: None,
            error_page: false,
            elapsed: Duration::from_micros(80),
            upstream: None,
            upstream_status: None,
            upstream_elapsed: None,
            upstream_connect: None,
            upstream_header: None,
        };
        const BATCH: usize = 128;
        const BATCHES: usize = 100;
        let measure = |log: &AccessLog| {
            let mut total = Duration::ZERO;
            for _ in 0..BATCHES {
                let start = Instant::now();
                for _ in 0..BATCH {
                    black_box(log).http(black_box(record));
                }
                total += start.elapsed();
                log.sink.flush(Instant::now() + Duration::from_secs(1));
            }
            total.as_nanos() as f64 / (BATCH * BATCHES) as f64
        };
        on.http(record);
        logs.flush();
        let mut disabled = Vec::new();
        let mut enabled = Vec::new();
        for _ in 0..5 {
            disabled.push(measure(&off));
            enabled.push(measure(&on));
        }
        disabled.sort_by(f64::total_cmp);
        enabled.sort_by(f64::total_cmp);
        assert_eq!(on.sink.dropped(), 0);
        assert_eq!(
            std::fs::read_to_string(file.path())
                .unwrap()
                .lines()
                .count(),
            5 * BATCH * BATCHES + 1
        );
        let off = disabled[2];
        let on = enabled[2];
        println!(
            "median {off:.0} ns/request off, {on:.0} ns/request on, delta {:.0} ns/request",
            on - off
        );
    }
}
