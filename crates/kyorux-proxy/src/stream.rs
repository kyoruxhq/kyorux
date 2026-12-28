//! Native stream service. Sessions keep the revision selected at preread.

mod listen;
#[cfg(target_os = "linux")]
mod packet_info;
mod preread;
mod tls;
mod udp;

use std::io::{self, ErrorKind};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Result;
use async_trait::async_trait;
use kyorux_config::{CertificatePair, HashInput, Protocol, Uuid};
use kyorux_pdk::{EntityStore, StreamAttempt, StreamLog};
use kyorux_router::StreamRequest;
use pingora_core::server::ShutdownWatch;
use pingora_core::services::background::BackgroundService;
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout};

use crate::balancer::{Attempt, Observation};
use crate::node_log::{AccessLog, StreamRecord};
use crate::plugin_call::call;
use crate::reload::Reload;
use crate::revision::{ChainEntry, Upstream};
use crate::{RealIp, Revision};

pub use listen::StreamListener;
use listen::{Flags, Listener, SocketListener};
pub(crate) use tls::default_certificates;

const PREREAD_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_SESSIONS: usize = 4096;

pub(crate) struct Gateway {
    listener: Listener,
    runtime: Arc<Runtime>,
}

impl Gateway {
    pub(crate) fn local_addr(&self) -> io::Result<SocketAddr> {
        match &self.listener.socket {
            SocketListener::Tcp(listener) => listener.local_addr(),
            SocketListener::Udp(socket) => socket.local_addr(),
        }
    }
}

pub(crate) fn bind(
    config: &[StreamListener],
    fallback: Vec<CertificatePair>,
    reload: Arc<Reload>,
    real_ip: Arc<RealIp>,
    access_log: AccessLog,
    policy: &crate::TlsPolicy,
) -> Result<Vec<Gateway>> {
    let listeners = listen::bind(config)?;
    if listeners.is_empty() {
        return Ok(Vec::new());
    }
    let server = listeners
        .iter()
        .any(|listener| listener.flags.ssl)
        .then(|| tls::Server::new(fallback, policy))
        .transpose()?;
    let runtime = Arc::new(Runtime {
        reload,
        server,
        real_ip,
        access_log,
    });
    Ok(listeners
        .into_iter()
        .map(|listener| Gateway {
            listener,
            runtime: runtime.clone(),
        })
        .collect())
}

#[async_trait]
impl BackgroundService for Gateway {
    async fn start(&self, shutdown: ShutdownWatch) {
        let result = async {
            match &self.listener.socket {
                SocketListener::Tcp(listener) => {
                    let listener = TcpListener::from_std(listener.try_clone()?)?;
                    self.runtime
                        .accept_tcp(listener, self.listener.flags, shutdown)
                        .await
                }
                SocketListener::Udp(socket) => {
                    let socket = UdpSocket::from_std(socket.try_clone()?)?;
                    self.runtime.accept_udp(socket, shutdown).await
                }
            }
        }
        .await;
        if let Err(error) = result {
            tracing::error!(target: "kyorux::node_log::stream", %error, "stream listener stopped");
        }
    }
}

struct Runtime {
    reload: Arc<Reload>,
    server: Option<tls::Server>,
    real_ip: Arc<RealIp>,
    access_log: AccessLog,
}

struct Session {
    revision: Arc<Revision>,
    started: Instant,
    started_at: u64,
    client: SocketAddr,
    local: SocketAddr,
    route: Option<Uuid>,
    status: u16,
    proxied: bool,
    received: u64,
    sent: u64,
    upstream_sent: u64,
    upstream_received: u64,
    upstream_address: Option<SocketAddr>,
    tls: Option<Value>,
    tries: Vec<StreamAttempt>,
    collect_attempts: bool,
    chain: Vec<Arc<ChainEntry>>,
}

impl Session {
    fn new(revision: Arc<Revision>, client: SocketAddr, local: SocketAddr) -> Self {
        Self {
            revision,
            started: Instant::now(),
            started_at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64,
            client,
            local,
            route: None,
            status: 500,
            proxied: false,
            received: 0,
            sent: 0,
            upstream_sent: 0,
            upstream_received: 0,
            upstream_address: None,
            tls: None,
            tries: Vec::new(),
            collect_attempts: false,
            chain: Vec::new(),
        }
    }

    fn select(&mut self, sni: Option<&str>, udp: bool) -> Option<Uuid> {
        self.route = self.revision.stream_router.select(&StreamRequest {
            source: self.client,
            destination: self.local,
            sni,
            udp,
        });
        self.route
    }

    fn preread(&mut self, id: Uuid) -> Option<Uuid> {
        let route = &self.revision.routes[&id];
        for slot in &self.revision.stream_routes[&id].slots {
            if let Some(plugin) = slot.resolve(id, route.service_id, None) {
                self.chain.push(plugin.clone());
                self.collect_attempts |= plugin.needs_log_serialization || plugin.name == "zipkin";
                if let Some(status) = call(plugin.name, "preread", || {
                    plugin.instance.preread(self.client.ip())
                })
                .unwrap_or(Some(500))
                {
                    self.status = status;
                    return None;
                }
            }
        }
        if route.service_id.is_none() {
            self.status = 503;
        }
        route.service_id
    }

    fn log(&self, gateway_time: Duration) {
        let chain = if self.route.is_none() {
            &self.revision.stream_globals
        } else {
            &self.chain
        };
        if chain.is_empty() {
            return;
        }
        let route = self.route.map(|id| &self.revision.routes[&id]);
        let service = route.and_then(|route| route.service_id);
        let elapsed = self.started.elapsed();
        let serialized = chain.iter().any(|p| p.needs_log_serialization).then(|| {
            let mut session = json!({
                "received": self.received, "sent": self.sent,
                "status": self.status, "server_port": self.local.port()
            });
            if let Some(tls) = &self.tls {
                session["tls"] = tls.clone();
            }
            let mut json = json!({
                "session": session,
                "upstream": {"received": self.upstream_received, "sent": self.upstream_sent},
                "latencies": {"session": elapsed.as_millis() as u64, "kong": gateway_time.as_millis() as u64},
                "client_ip": self.client.ip().to_string(), "started_at": self.started_at,
                "workspace_name": "default"
            });
            if let Some(id) = self.route {
                json["route"] = json!(self.revision.entities.select("routes", &id.to_string()).as_deref());
            }
            if let Some(id) = service {
                json["service"] = json!(self.revision.entities.select("services", &id.to_string()).as_deref());
                json["tries"] = json!(self.tries.iter().map(|attempt| {
                    let time_ns = self.started_at * 1_000_000 + attempt.started.as_nanos() as u64;
                    let mut record = json!({
                        "ip": attempt.address.ip().to_string(), "port": attempt.address.port(),
                        "balancer_start": time_ns / 1_000_000, "balancer_start_ns": time_ns,
                        "balancer_latency": attempt.selection.as_millis() as u64,
                        "balancer_latency_ns": attempt.selection.as_nanos() as u64,
                    });
                    if let Some(code) = attempt.failure {
                        record["state"] = json!("failed");
                        record["code"] = json!(code);
                    }
                    record
                }).collect::<Vec<_>>());
            }
            json
        });
        let mut route_id = Uuid::encode_buffer();
        let mut service_id = Uuid::encode_buffer();
        let log = StreamLog {
            client: self.client,
            started_at_ms: self.started_at,
            route_id: self
                .route
                .map(|id| &*id.hyphenated().encode_lower(&mut route_id)),
            service_id: service.map(|id| &*id.hyphenated().encode_lower(&mut service_id)),
            attempts: &self.tries,
            route: route.map(|route| route.name.as_str()),
            service: route.and_then(|route| route.service_name.as_deref()),
            status: self.status,
            proxied: self.proxied,
            elapsed,
            gateway_time,
            received: self.received,
            sent: self.sent,
            serialized: serialized.as_ref(),
        };
        for plugin in chain {
            let _ = call(plugin.name, "stream_log", || {
                plugin.instance.stream_log(&log)
            });
        }
    }

    fn record_attempt(
        &mut self,
        addr: SocketAddr,
        host: &str,
        started: Instant,
        selected: Instant,
        failure: Option<u16>,
    ) {
        self.upstream_address = Some(addr);
        if self.collect_attempts {
            self.tries.push(StreamAttempt {
                address: addr,
                hostname: host.to_owned(),
                started: started - self.started,
                selection: selected - started,
                connected: selected.elapsed(),
                failure,
            });
        }
    }
}

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

impl Runtime {
    fn log(&self, session: &Session, gateway_time: Duration, udp: bool) {
        if self.access_log.enabled() {
            self.access_log.stream(StreamRecord {
                client: session.client.ip(),
                udp,
                status: session.status,
                sent: session.sent,
                received: session.received,
                elapsed: session.started.elapsed(),
                upstream: session.upstream_address,
            });
        }
        session.log(gateway_time);
    }

    async fn accept_tcp(
        self: &Arc<Self>,
        listener: TcpListener,
        flags: Flags,
        mut shutdown: ShutdownWatch,
    ) -> io::Result<()> {
        let mut sessions = JoinSet::new();
        loop {
            tokio::select! {
                _ = shutdown.changed() => break,
                Some(_) = sessions.join_next(), if !sessions.is_empty() => {}
                socket = listener.accept(), if sessions.len() < MAX_SESSIONS => {
                    let (socket, client) = socket?;
                    let runtime = self.clone();
                    sessions.spawn(async move { runtime.tcp(socket, client, flags).await });
                }
            }
        }
        drop(listener);
        // Keep established sessions until Pingora's service shutdown deadline.
        while sessions.join_next().await.is_some() {}
        Ok(())
    }

    async fn tcp(&self, mut socket: TcpStream, peer: SocketAddr, flags: Flags) {
        let Some(revision) = self.reload.active.load_full() else {
            return;
        };
        let Ok(local) = socket.local_addr() else {
            return;
        };
        let _ = socket.set_nodelay(true);
        if let Some(keepalive) = flags.keepalive {
            let _ = socket2::SockRef::from(&socket).set_keepalive(keepalive);
        }
        let mut session = Session::new(revision, peer, local);
        let deadline = Instant::now() + PREREAD_TIMEOUT;
        if flags.proxy_protocol {
            match tokio::time::timeout_at(deadline, crate::proxy_protocol::read(&mut socket)).await
            {
                Ok(Ok(Some(address))) if self.real_ip.trusted(peer.ip()) => {
                    session.client = address
                }
                Ok(Ok(_)) => {}
                _ => {
                    session.status = 400;
                    tracing::error!(target: "kyorux::node_log::stream", "failed to read PROXY header");
                    self.log(&session, session.started.elapsed(), false);
                    return;
                }
            }
        }
        let mut sni = None;
        let mut passthrough = false;
        let mut client: Box<dyn Io> = if flags.ssl {
            let Ok(Ok((prefix, name))) =
                tokio::time::timeout_at(deadline, preread::client_hello(&mut socket)).await
            else {
                session.status = 400;
                tracing::info!(target: "kyorux::node_log::stream", "failed to read TLS ClientHello");
                self.log(&session, session.started.elapsed(), false);
                return;
            };
            sni = name;
            let Some(id) = session.select(sni.as_deref(), false) else {
                self.log(&session, session.started.elapsed(), false);
                return;
            };
            let protocols = &session.revision.stream_routes[&id].protocols;
            let replay = preread::Replay {
                io: socket,
                prefix: std::io::Cursor::new(prefix),
            };
            if protocols.contains(&Protocol::TlsPassthrough) {
                passthrough = true;
                Box::new(replay)
            } else if protocols.contains(&Protocol::Tls) {
                let server = self.server.as_ref().expect("SSL listener");
                let Ok(Ok(ssl)) = tokio::time::timeout_at(
                    deadline,
                    server.accept(&session.revision, sni.as_deref(), replay),
                )
                .await
                else {
                    tracing::info!(target: "kyorux::node_log::stream", "stream TLS handshake failed");
                    self.log(&session, session.started.elapsed(), false);
                    return;
                };
                session.tls = Some(tls::info(ssl.ssl()));
                Box::new(ssl)
            } else {
                self.log(&session, session.started.elapsed(), false);
                return;
            }
        } else {
            Box::new(socket)
        };
        let route = session.select(sni.as_deref(), false);
        let service = route.and_then(|id| session.preread(id));
        if let Some(service) = service {
            let revision = session.revision.clone();
            let up = &revision.upstreams[&service];
            let preserve_host = route.is_some_and(|id| revision.routes[&id].preserve_host);
            let host = sni.as_deref().filter(|_| preserve_host);
            if let Some((mut upstream, peer)) =
                self.connect_tcp(up, &mut session, host, passthrough).await
            {
                let gateway_time = session.started.elapsed();
                session.proxied = true;
                let observation = relay(&mut client, &mut upstream, up, &mut session).await;
                session.status = match observation {
                    Observation::Status(status) => status,
                    Observation::Success => 200,
                    Observation::TcpFailure => 502,
                    Observation::Timeout => 200,
                };
                if let Some((attempt, balancer)) = peer.as_ref().zip(up.balancer.as_ref()) {
                    attempt.report(balancer, observation);
                }
                self.log(&session, gateway_time, false);
                return;
            }
        }
        self.log(&session, session.started.elapsed(), false);
    }

    async fn endpoint<'a>(
        &self,
        up: &'a Upstream,
        hash: u32,
        tried: &mut Vec<usize>,
    ) -> Option<(SocketAddr, &'a str, Option<Attempt>)> {
        if let Some(balancer) = &up.balancer {
            let peer = balancer.select(&self.reload.dns, hash, tried, None).await?;
            tried.push(peer.index);
            let host = balancer
                .config
                .host_header
                .as_deref()
                .unwrap_or_else(|| balancer.target_host(&peer));
            return Some((peer.address(), host, Some(peer)));
        }
        let addr = self.reload.dns.resolve(&up.host, up.port).await?;
        Some((addr, &up.host, None))
    }

    async fn connect_tcp(
        &self,
        up: &Upstream,
        session: &mut Session,
        host: Option<&str>,
        passthrough: bool,
    ) -> Option<(Box<dyn Io>, Option<Attempt>)> {
        let hash = affinity(up, session.client.ip());
        let mut tried = Vec::new();
        let mut tls_host = host;
        for _ in 0..=up.retries {
            let started = Instant::now();
            let Some((addr, hostname, attempt)) = self.endpoint(up, hash, &mut tried).await else {
                session.status = 503;
                break;
            };
            let selected = Instant::now();
            let srv = attempt
                .as_ref()
                .zip(up.balancer.as_ref())
                .and_then(|(attempt, balancer)| {
                    balancer
                        .config
                        .host_header
                        .is_none()
                        .then(|| balancer.srv_host(attempt))
                        .flatten()
                });
            let tls_host = *tls_host.get_or_insert(hostname);
            let selected_host = srv.unwrap_or(hostname);
            let tls_host = host.unwrap_or(srv.unwrap_or(tls_host));
            let connected = timeout(up.connect_timeout, async {
                let socket = TcpStream::connect(addr).await?;
                let _ = socket.set_nodelay(true);
                let socket: Box<dyn Io> = if up.tls && !passthrough {
                    Box::new(
                        crate::upstream_tls::connect(
                            socket,
                            tls_host,
                            up.stream_tls.as_ref().expect("TLS service connector"),
                            up.tls_verify.unwrap_or(false),
                        )
                        .await
                        .inspect_err(|error| {
                            tracing::warn!(target: "kyorux::node_log::stream", %addr, %error, "stream upstream TLS handshake failed");
                        })?,
                    )
                } else {
                    Box::new(socket)
                };
                Ok::<_, anyhow::Error>(socket)
            })
            .await;
            let observation = match connected {
                Ok(Ok(io)) => {
                    session.record_attempt(addr, selected_host, started, selected, None);
                    return Some((io, attempt));
                }
                Ok(Err(_)) => Observation::TcpFailure,
                Err(_) => Observation::Timeout,
            };
            let code = if matches!(observation, Observation::Timeout) {
                504
            } else {
                502
            };
            tracing::error!(target: "kyorux::node_log::stream", %addr, code, "stream upstream connection failed");
            session.record_attempt(addr, selected_host, started, selected, Some(code));
            session.status = 502;
            if let Some((attempt, balancer)) = attempt.as_ref().zip(up.balancer.as_ref()) {
                attempt.report(balancer, observation);
            }
        }
        None
    }
}

fn affinity(up: &Upstream, client: IpAddr) -> u32 {
    let key = up
        .balancer
        .as_ref()
        .filter(|b| {
            matches!(b.config.hash_on, HashInput::Ip)
                || matches!(b.config.hash_fallback, HashInput::Ip)
        })
        .map(|_| client.to_string());
    xxhash_rust::xxh32::xxh32(key.as_deref().unwrap_or_default().as_bytes(), 0)
}

#[derive(Default)]
struct Count {
    read: u64,
    written: u64,
}

async fn relay(
    client: &mut dyn Io,
    upstream: &mut dyn Io,
    up: &Upstream,
    session: &mut Session,
) -> Observation {
    let (cr, cw) = tokio::io::split(client);
    let (ur, uw) = tokio::io::split(upstream);
    let mut upload = Count::default();
    let mut download = Count::default();
    let last_read = Mutex::new(Instant::now());
    let copy = async {
        tokio::try_join!(
            copy_half(cr, uw, up.write_timeout, &last_read, &mut upload),
            copy_half(ur, cw, up.write_timeout, &last_read, &mut download)
        )
    };
    let idle = async {
        loop {
            let deadline = *last_read.lock().unwrap() + up.read_timeout;
            if Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep_until(deadline).await;
        }
    };
    let result = tokio::select! {
        result = copy => result,
        _ = idle => Err(ErrorKind::TimedOut.into()),
    };
    session.received = upload.read;
    session.sent = download.written;
    session.upstream_sent = upload.written;
    session.upstream_received = download.read;
    match result {
        Ok(_) => Observation::Success,
        Err(error) if error.kind() == ErrorKind::TimedOut => Observation::Timeout,
        Err(_) => Observation::TcpFailure,
    }
}

async fn copy_half(
    mut source: impl AsyncRead + Unpin,
    mut target: impl AsyncWrite + Unpin,
    write_timeout: Duration,
    last_read: &Mutex<Instant>,
    count: &mut Count,
) -> io::Result<()> {
    let mut buffer = [0; 8192];
    loop {
        let size = source.read(&mut buffer).await?;
        if size == 0 {
            return timeout(write_timeout, target.shutdown()).await?;
        }
        *last_read.lock().unwrap() = Instant::now();
        count.read += size as u64;
        let mut bytes = &buffer[..size];
        while !bytes.is_empty() {
            let size = timeout(write_timeout, target.write(bytes)).await??;
            if size == 0 {
                return Err(ErrorKind::WriteZero.into());
            }
            bytes = &bytes[size..];
            count.written += size as u64;
        }
    }
}
