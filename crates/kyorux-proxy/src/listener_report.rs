//! Internal integration test startup handshake over a private file.

use std::fmt::Write as _;
use std::io::Write as _;
use std::net::SocketAddr;
use std::path::PathBuf;

use async_trait::async_trait;
use pingora_core::server::ShutdownWatch;
use pingora_core::services::background::BackgroundService;

use crate::{Listener, worker::Worker};

const REPORT_FILE: &str = "KYORUX_TEST_LISTENERS_FILE";

pub(super) fn requested() -> bool {
    std::env::var_os(REPORT_FILE).is_some()
}

pub(super) struct ListenerReport {
    path: Option<PathBuf>,
    contents: String,
}

impl ListenerReport {
    pub(super) fn from_env() -> Self {
        Self {
            path: std::env::var_os(REPORT_FILE).map(PathBuf::from),
            contents: String::new(),
        }
    }

    pub(super) fn enabled(&self) -> bool {
        self.path.is_some()
    }

    pub(super) fn record(&mut self, kind: &str, address: SocketAddr) {
        writeln!(self.contents, "{kind} {address}").unwrap();
    }

    pub(super) fn record_http<A>(
        &mut self,
        kind: &str,
        listeners: &[Listener],
        worker: &Worker<A>,
    ) -> anyhow::Result<()> {
        if self.enabled() {
            for (listener, address) in listeners.iter().zip(worker.local_addrs()) {
                let kind = if kind == "proxy" && listener.tls {
                    "proxy_tls"
                } else {
                    kind
                };
                self.record(kind, address?);
            }
        }
        Ok(())
    }
}

#[async_trait]
impl BackgroundService for ListenerReport {
    async fn start(&self, _shutdown: ShutdownWatch) {
        // All sockets are bound and the reload service has installed SIGHUP.
        // The trailer lets the reader distinguish a complete report.
        let contents = format!("{}ready\n", self.contents);
        let path = self.path.as_ref().expect("listener report enabled");
        let result = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .and_then(|mut file| file.write_all(contents.as_bytes()));
        if let Err(error) = result {
            tracing::error!(%error, "could not report test listeners");
        }
    }
}
