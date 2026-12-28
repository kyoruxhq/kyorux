//! Pingora integration: request lifecycle, plugin dispatch and upstream I/O.

mod balancer;
mod control;
mod dns;
mod error_pages;
mod h2_guard;
mod header_limits;
mod headers;
mod hybrid;
mod ingress;
#[cfg(unix)]
mod listener_report;
mod log_plugins;
pub mod node_log;
mod oauth2;
mod plugin_call;
mod postgres;
pub use postgres::{declarative, migrations};
pub mod process;
mod proxy;
mod proxy_protocol;
mod real_ip;
mod reload;
mod replay;
mod revision;
mod settings;
mod stream;
mod tls;
mod trace;
mod upstream;
mod upstream_tls;
#[cfg(unix)]
mod worker;

use std::collections::HashMap;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;

use anyhow::Context;
use async_trait::async_trait;
use http::uri::Authority;
use kyorux_pdk::DefaultsProfile;
use kyorux_plugins::prometheus::Metrics;
use pingora_core::apps::{HttpServerApp, HttpServerOptions, ReusedHttpStream, ServerApp};
use pingora_core::protocols::Stream;
use pingora_core::protocols::http::ServerSession;
use pingora_core::server::configuration::ServerConf;
use pingora_core::server::{RunArgs, Server, ShutdownWatch};
use pingora_core::services::ServiceHandle;
use pingora_core::services::{background::background_service, listening::Service};
use pingora_proxy::HttpProxy;

use crate::control::{Admin, Control, Status};
use crate::node_log::ListenerLog;
use crate::reload::{Reload, ReloadSignal};

pub use control::AdminAuth;
pub use dns::{DnsOptions, DnsRecord};
pub use headers::EnabledHeaders;
pub use hybrid::{
    ClusterOptions, ClusterProxy, ClusterTrust, ControlPlaneOptions, DataPlaneOptions,
};
pub use ingress::{AccessRules, HttpLimits, Ingress};
pub use kyorux_plugins::KONG_VERSION;
pub use kyorux_plugins::lua_function::{load_vaults, validate_settings as validate_lua_settings};
pub use kyorux_plugins::traces::logs as otel_logs;
pub use kyorux_wasm::{HttpAllow as PluginHttpAllow, Limits as PluginLimits, PluginSet};
pub use postgres::{PostgresEndpoint, PostgresOptions};
pub use proxy::KyoruxProxy;
#[cfg(fuzzing)]
pub use proxy::fuzz;
pub use real_ip::{RealIp, TrustedIp};
pub use revision::Revision;
pub use settings::{
    ConfigSource, Keepalive, Listener, PluginFolder, RevisionSettings, TlsIdentity,
    cluster_certificate, load_ca,
};
pub use stream::StreamListener;
pub use tls::{ListenerPolicies, TlsPolicy};
pub use trace::settings as tracing_settings;

// Pingora's normal TLS accept and h2c preface probe precede its HTTP
// handler. Both must consume the first request's header budget.
struct HttpListener<A> {
    app: Arc<A>,
    tls: Option<tls::HttpTls>,
    limits: HttpLimits,
    metrics: Option<Arc<Metrics>>,
    proxy_protocol: bool,
    error_pages: Option<Arc<error_pages::ParserErrors>>,
}

trait HttpListenerApp: HttpServerApp {
    fn listener_log(&self) -> ListenerLog {
        ListenerLog::Proxy
    }

    fn process_http1<'a>(
        self: &'a Arc<Self>,
        session: ServerSession,
        shutdown: &'a ShutdownWatch,
    ) -> impl Future<Output = Option<ReusedHttpStream>> + Send + 'a;
}

impl<A: pingora_core::apps::http_app::ServeHttp + Send + Sync> HttpListenerApp for Control<A> {
    fn listener_log(&self) -> ListenerLog {
        self.2
    }

    fn process_http1<'a>(
        self: &'a Arc<Self>,
        session: ServerSession,
        shutdown: &'a ShutdownWatch,
    ) -> impl Future<Output = Option<ReusedHttpStream>> + Send + 'a {
        self.process_new_http(session, shutdown)
    }
}

#[async_trait]
impl<A: HttpListenerApp + Send + Sync + 'static> ServerApp for HttpListener<A> {
    async fn process_new(
        self: &Arc<Self>,
        mut stream: Stream,
        shutdown: &ShutdownWatch,
    ) -> Option<Stream> {
        use tokio::io::AsyncReadExt;
        use tokio::time::{Instant, sleep, timeout_at};

        let first_deadline = Instant::now() + self.limits.header_deadline();
        let options = self.app.server_options();
        if self.proxy_protocol {
            match timeout_at(first_deadline, proxy_protocol::read(&mut stream)).await {
                Ok(Ok(Some(source))) => {
                    use pingora_core::protocols::raw_connect::ProxyDigest;

                    // The connection digest survives TLS, HTTP/2 multiplexing and
                    // HTTP/1 reuse. Keep the kernel peer address alongside it.
                    stream.set_proxy_digest(ProxyDigest::new(
                        Box::new(
                            pingora_http::ResponseHeader::build(200, None).expect("valid status"),
                        ),
                        Some(Box::new(source)),
                    ));
                }
                Ok(Ok(None)) => {}
                _ => {
                    self.app.listener_log().proxy_protocol_error();
                    return None;
                }
            }
        }
        if let Some(tls) = &self.tls {
            let peer = stream
                .get_socket_digest()
                .and_then(|digest| digest.peer_addr().cloned());
            stream = match timeout_at(first_deadline, tls.accept(stream)).await {
                Ok(Ok(stream)) => stream,
                result => {
                    let error = result.ok().and_then(Result::err);
                    self.app.listener_log().handshake_error(peer, error);
                    return None;
                }
            };
        }
        let _active = self.metrics.as_ref().map(|m| m.connection_opened());
        let h2 = if self.tls.is_some() {
            matches!(
                stream.selected_alpn_proto(),
                Some(pingora_core::protocols::ALPN::H2)
            )
        } else if options.is_some_and(|o| o.h2c) {
            const PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
            let mut buf = [0; PREFACE.len()];
            timeout_at(first_deadline, stream.try_peek(&mut buf))
                .await
                .ok()?
                .ok()?;
            &buf == PREFACE
        } else {
            false
        };
        if h2 {
            let stream = h2_guard::guard(stream, first_deadline, self.limits);
            return self.app.process_new(stream, shutdown).await;
        }

        let prefix = header_limits::read(
            &mut stream,
            bytes::BytesMut::new(),
            self.limits,
            first_deadline,
        )
        .await?;
        let mut session = if let Some(errors) = &self.error_pages {
            errors.prepare(stream, prefix, first_deadline).await?
        } else {
            let mut session = ServerSession::new_http1(stream);
            session.set_pipelined_prefix(prefix);
            session
        };
        session.set_keepalive_reuses_remaining(self.limits.keepalive_requests);
        let mut stop = shutdown.clone();
        // Reuse the shutdown subscription and extend the same idle timer
        // instead of registering and cancelling both on every request.
        let stopping = stop.changed();
        let idle = sleep(self.limits.idle_timeout);
        tokio::pin!(stopping, idle);
        let mut deadline = Some(first_deadline);
        loop {
            let request = self.app.process_http1(session, shutdown);
            let reused = match deadline {
                Some(deadline) => ingress::with_deadline(Some(deadline), request).await,
                None => request.await,
            };
            let (mut stream, settings) = reused?.consume();
            if *shutdown.borrow() {
                return None;
            }
            // Keepalive idle time precedes the next header deadline. Give
            // Pingora the first read in its normal parser buffer, without
            // enabling pipelining or copying the bytes.
            let mut prefix = bytes::BytesMut::with_capacity(4096);
            idle.as_mut()
                .reset(Instant::now() + self.limits.idle_timeout);
            let n = tokio::select! {
                biased;
                result = stream.read_buf(&mut prefix) => result.ok()?,
                _ = &mut idle => return None,
                _ = &mut stopping => return None,
            };
            if n == 0 {
                return None;
            }
            // Pingora parses a supplied prefix before reading again. A
            // complete header in the first read needs no further timer.
            // In particular, leading blank lines alone never qualify.
            let complete = header_limits::complete(&prefix);
            let fits = complete && prefix.len() <= self.limits.header_buffer;
            let parser_deadline = (!fits || self.error_pages.is_some())
                .then(|| Instant::now() + self.limits.header_deadline());
            deadline = parser_deadline.filter(|_| !complete);
            if let Some(end) = parser_deadline {
                prefix = header_limits::read(&mut stream, prefix, self.limits, end).await?;
            }
            if let Some((errors, end)) = self.error_pages.as_ref().zip(parser_deadline) {
                session = errors.prepare(stream, prefix, end).await?;
            } else {
                session = ServerSession::new_http1(stream);
                session.set_pipelined_prefix(prefix);
            }
            if let Some(settings) = settings {
                settings.apply_to_session(&mut session);
            }
            session.set_keepalive(None);
        }
    }

    async fn cleanup(&self) {
        self.app.http_cleanup().await;
    }
}

struct ProxyApp {
    proxy: Arc<HttpProxy<KyoruxProxy>>,
    limits: HttpLimits,
}

fn http_options(h2c: bool, limits: HttpLimits) -> HttpServerOptions {
    let mut options = HttpServerOptions::default();
    options.h2c = h2c;
    options.h2_idle_timeout = Some(limits.idle_timeout);
    options
}

impl HttpListenerApp for ProxyApp {
    fn process_http1<'a>(
        self: &'a Arc<Self>,
        session: ServerSession,
        shutdown: &'a ShutdownWatch,
    ) -> impl Future<Output = Option<ReusedHttpStream>> + Send + 'a {
        otel_logs::scope(self.proxy.process_new_http(session, shutdown))
    }
}

#[async_trait]
impl HttpServerApp for ProxyApp {
    fn server_options(&self) -> Option<&HttpServerOptions> {
        self.proxy.server_options()
    }

    fn h2_options(&self) -> Option<pingora_core::protocols::http::v2::server::H2Options> {
        Some(self.limits.h2_options())
    }

    async fn http_cleanup(&self) {
        self.proxy.http_cleanup().await;
    }

    async fn process_new_http(
        self: &Arc<Self>,
        mut session: ServerSession,
        shutdown: &ShutdownWatch,
    ) -> Option<ReusedHttpStream> {
        // Scope the timer to the stream. The body pump starts it after
        // access and upstream connection setup.
        if session.as_http2().is_some() && !self.limits.accept_h2(&mut session) {
            return None;
        }
        let upload = session.as_http2().is_some() && !session.is_body_done();
        let request = otel_logs::scope(self.proxy.process_new_http(session, shutdown));
        if upload {
            ingress::with_deadline(None, request).await
        } else {
            request.await
        }
    }
}

#[derive(Default)]
pub struct ServeOptions {
    pub ingress: Ingress,
    pub error_templates: Option<Arc<kyorux_pdk::errors::ErrorTemplates>>,
    pub tls: ListenerPolicies,
    pub config: Option<ConfigSource>,
    pub logs: node_log::Logs,
    pub shared_dict_sizes: HashMap<String, usize>,
    pub cluster: Option<ClusterOptions>,
    pub postgres: Option<PostgresOptions>,
    pub state_dir: Option<PathBuf>,
    pub proxy: Vec<Listener>,
    pub stream: Vec<StreamListener>,
    pub admin: Vec<Listener>,
    pub admin_auth: AdminAuth,
    pub admin_configuration: std::collections::BTreeMap<String, String>,
    pub status: Vec<Listener>,
    pub proxy_identity: Vec<TlsIdentity>,
    pub admin_identity: Vec<TlsIdentity>,
    pub status_identity: Vec<TlsIdentity>,
    pub client_ssl: Option<TlsIdentity>,
    pub client_ssl_enabled: bool,
    pub lua_sidecar: Option<LuaSidecar>,
    pub defaults: DefaultsProfile,
    pub router_flavor: kyorux_config::RouterFlavor,
    pub headers: EnabledHeaders,
    pub upstream_request_id: bool,
    pub port_maps: HashMap<u16, u16>,
    pub threads: usize,
    pub dns: Option<DnsOptions>,
    pub keepalive: Keepalive,
    pub real_ip: RealIp,
    /// Defaults to 1 MiB when unset.
    pub pre_auth_body_limit: Option<usize>,
    pub instrumentation: kyorux_pdk::tracing::Instrumentation,
    pub revision: Arc<RevisionSettings>,
}

#[derive(Clone, Debug)]
pub struct LuaSidecar {
    host: String,
    port: u16,
}

impl FromStr for LuaSidecar {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let error = "expected a Lua sidecar host:port with a nonzero port";
        let authority = value.parse::<Authority>().map_err(|_| error)?;
        let port = authority
            .port_u16()
            .filter(|&port| port != 0)
            .ok_or(error)?;
        if authority.host().is_empty() || value.contains('@') {
            return Err(error);
        }
        Ok(Self {
            host: authority.host().into(),
            port,
        })
    }
}

/// Serves declarative revisions until the process receives a termination signal.
pub fn serve(options: ServeOptions) -> anyhow::Result<()> {
    serve_with_control(options, None)
}

pub fn serve_with_control(
    options: ServeOptions,
    control: Option<&process::ProcessControl>,
) -> anyhow::Result<()> {
    let logs = options.logs.clone();
    let result = run(options, control);
    logs.flush();
    result
}

fn run(options: ServeOptions, control: Option<&process::ProcessControl>) -> anyhow::Result<()> {
    let (shutdown_signal, shutdown) = process::Shutdown::new()?;
    let mut report = listener_report::ListenerReport::from_env();
    let load_identities = |listeners: &[Listener], identities: &[TlsIdentity], property| {
        if !listeners.iter().any(|listener| listener.tls) {
            return Ok(vec![]);
        }
        if identities.is_empty() {
            return settings::self_signed().map(|cert| vec![cert]);
        }
        identities
            .iter()
            .map(|identity| identity.load(property))
            .collect()
    };
    let stream_tls = options.stream.iter().any(StreamListener::tls);
    let proxy_certs = if stream_tls {
        if options.proxy_identity.is_empty() {
            stream::default_certificates()?
        } else {
            options
                .proxy_identity
                .iter()
                .map(|identity| identity.load("ssl"))
                .collect::<anyhow::Result<_>>()?
        }
    } else {
        load_identities(&options.proxy, &options.proxy_identity, "ssl")?
    };
    let admin_certs = load_identities(&options.admin, &options.admin_identity, "admin_ssl")?;
    let status_certs = load_identities(&options.status, &options.status_identity, "status_ssl")?;
    let client_identity = match options.client_ssl.as_ref() {
        Some(identity) => Some(Arc::new(identity.load("client_ssl")?)),
        None if options.client_ssl_enabled => Some(Arc::new(settings::self_signed()?)),
        None => None,
    };
    // Kong's Lua cosocket trust bundle does not populate the HTTP proxy's store.
    upstream_tls::system_roots().map_err(anyhow::Error::msg)?;
    let (dp, cp) = match options.cluster {
        Some(ClusterOptions::DataPlane(dp)) => (Some(dp), None),
        Some(ClusterOptions::ControlPlane(cp)) => (None, Some(cp)),
        None => (None, None),
    };
    let data_plane = dp.is_some();
    if cp.is_some() {
        anyhow::ensure!(
            options.postgres.is_some(),
            "role = control_plane requires database = postgres"
        );
        anyhow::ensure!(
            !options.admin.is_empty(),
            "role = control_plane requires admin_listen"
        );
        anyhow::ensure!(
            options.proxy.is_empty() && options.stream.is_empty(),
            "control plane cannot proxy traffic"
        );
    }
    let database = options.postgres.is_some();
    let unconfigured = !data_plane && !database && options.config.is_none();
    let source = match (database, data_plane, options.config) {
        (true, false, None) => reload::Source::Postgres,
        (true, _, _) => anyhow::bail!(
            "database = postgres cannot be used with role = data_plane or declarative input"
        ),
        (false, true, seed) => reload::Source::DataPlane(seed),
        (false, false, Some(config)) => reload::Source::Local(config),
        (false, false, None) => reload::Source::Unconfigured,
    };
    let mut reload = Reload::new(
        source,
        options.state_dir,
        options.defaults,
        options.lua_sidecar.is_some(),
        options.router_flavor,
    );
    reload.configure_dicts(options.shared_dict_sizes);
    reload.logs = options.logs.clone();
    reload.dns = Arc::new(dns::DnsCache::new(
        options.dns,
        reload.dict_capacity("kong_dns_cache"),
    )?);
    reload.settings = options.revision;
    let revision_settings = Arc::make_mut(&mut reload.settings);
    revision_settings.pdk.dns = Some(reload.dns.clone());
    revision_settings.upstream_client_identity = client_identity;
    let folder_plugins = std::mem::take(&mut revision_settings.folder_plugins);
    reload.initialize_folder_plugins(folder_plugins);
    reload.admin_enabled = !options.admin.is_empty();
    let admin_node = reload.admin_enabled.then(|| {
        control::Node::new(
            options.admin_configuration,
            options.admin_auth,
            options.headers,
            &reload,
            [
                ("proxy", options.proxy.as_slice()),
                ("admin", options.admin.as_slice()),
                ("status", options.status.as_slice()),
            ]
            .into_iter()
            .chain(cp.as_ref().map(|cp| ("cluster", cp.listeners.as_slice()))),
            &options.stream,
        )
    });
    let reload = Arc::new(reload);
    let cluster = dp
        .map(|options_cluster| hybrid::DataPlane::new(options_cluster, reload.clone()))
        .transpose()?;
    let database = options
        .postgres
        .map(|options| postgres::Postgres::new(options, reload.clone(), cp.as_ref()))
        .transpose()?;
    if database.is_none() && !reload.load_initial() {
        anyhow::ensure!(
            data_plane || unconfigured || !options.admin.is_empty() || !options.status.is_empty(),
            "no valid configuration available"
        );
        tracing::warn!("starting without an active configuration");
    }

    let separate_workers = cfg!(target_os = "linux")
        && options.threads > 1
        && options.proxy.iter().all(|listener| listener.reuseport);
    let conf = ServerConf {
        grace_period_seconds: control.map(|_| 5),
        work_stealing: !separate_workers,
        // Pingora multiplies each proxy's idle pool budget by this count.
        threads: if separate_workers {
            1
        } else {
            options.threads.max(1)
        },
        // Pingora counts attempts, while Kong caps the number of retries per service.
        max_retries: 32_768,
        upstream_keepalive_pool_size: options.keepalive.pool_size,
        ..ServerConf::default()
    };
    let mut server = Server::new_with_opt_and_conf(None, conf);
    server.bootstrap();
    let hup = server.add_service(background_service(
        "config reload",
        ReloadSignal(reload.clone()),
    ));
    let reopen = server.add_service(background_service(
        "node log rotation",
        options.logs.reopen_service(),
    ));
    hup.add_dependency(&reopen);
    if let Some(database) = database {
        let loader = server.add_service(background_service("PostgreSQL configuration", database));
        hup.add_dependency(&loader);
    }
    if let Some(cluster) = cluster {
        server
            .add_service(background_service("cluster full sync", cluster))
            .add_dependency(&hup);
    }
    if let Some(cp) = cp {
        for outlet in hybrid::ControlPlane::bind(cp, reload.clone())? {
            let address = outlet.local_addr()?;
            report.record("cluster", address);
            server
                .add_service(background_service(
                    &format!("cluster listener {address}"),
                    outlet,
                ))
                .add_dependency(&hup);
        }
    }
    let real_ip = Arc::new(options.real_ip);
    for (index, gateway) in stream::bind(
        &options.stream,
        if stream_tls {
            proxy_certs.clone()
        } else {
            Vec::new()
        },
        reload.clone(),
        real_ip.clone(),
        options.logs.access(ListenerLog::Stream),
        &options.tls.stream,
    )?
    .into_iter()
    .enumerate()
    {
        if report.enabled() {
            report.record("stream", gateway.local_addr()?);
        }
        let name = format!("stream listener {index}");
        server
            .add_service(background_service(&name, gateway))
            .add_dependency(&hup);
    }
    let config = server.configuration.clone();
    let port_maps = Arc::new(options.port_maps);
    let error_pages = options.error_templates.as_ref().map(|templates| {
        Arc::new(error_pages::ParserErrors {
            templates: templates.clone(),
            default_type: reload.settings.pdk.error_default_type.clone(),
            headers: options.headers,
        })
    });
    let make_service = |name, listeners: &[Listener], h2c| -> anyhow::Result<_> {
        let mut proxy = pingora_proxy::http_proxy(
            &config,
            KyoruxProxy {
                limits: options.ingress.proxy,
                access_rules: options.ingress.proxy_access.clone(),
                allow_debug_header: options.ingress.allow_debug_header,
                error_default_type: reload.settings.pdk.error_default_type.clone(),
                error_templates: options.error_templates.clone(),
                revision: reload.active.clone(),
                access_log: options.logs.access(ListenerLog::Proxy),
                headers: options.headers,
                dns: reload.dns.clone(),
                metrics: reload.metrics.clone(),
                lua_sidecar: options.lua_sidecar.clone(),
                instrumentation: options.instrumentation,
                upstream_request_id: options.upstream_request_id,
                idle_timeout: options.keepalive.idle_timeout,
                real_ip: real_ip.clone(),
                pre_auth_body_limit: options
                    .pre_auth_body_limit
                    .unwrap_or(proxy::DEFAULT_PRE_AUTH_BODY_LIMIT),
                port_maps: port_maps.clone(),
            },
        );
        if listeners[0].http2 {
            proxy.server_options = Some(http_options(h2c, options.ingress.proxy));
        }
        let mut service = http_service(
            name,
            Arc::new(ProxyApp {
                proxy: Arc::new(proxy),
                limits: options.ingress.proxy,
            }),
            listeners,
            &proxy_certs,
            reload.active.clone(),
            &options.tls.proxy,
            options.ingress.proxy,
        )?;
        let listener = service.app_logic_mut().expect("new service");
        listener.metrics = Some(reload.metrics.clone());
        listener.error_pages = error_pages.clone();
        Ok(service)
    };

    for listeners in listener_groups(options.proxy) {
        let h2c = listeners[0].http2 && !listeners[0].tls;
        let name = match (listeners[0].tls, listeners[0].http2) {
            (false, false) => "Pingora HTTP Proxy Service",
            (false, true) => "Pingora h2c Proxy Service",
            (true, false) => "Pingora HTTPS Proxy Service",
            (true, true) => "Pingora HTTPS HTTP/2 Proxy Service",
        };
        let name = if listeners[0].proxy_protocol {
            format!("{name} with PROXY protocol")
        } else {
            name.to_owned()
        };
        #[cfg(target_os = "linux")]
        if separate_workers {
            let services = (0..options.threads)
                .map(|i| make_service(format!("{name}-{i}"), &listeners, h2c))
                .collect::<anyhow::Result<Vec<_>>>()?;
            let workers = worker::bind(services, &listeners)?;
            report.record_http("proxy", &listeners, &workers[0])?;
            for worker in workers {
                server.add_service(worker).add_dependency(&hup);
            }
            continue;
        }
        let service = make_service(name, &listeners, h2c)?;
        register_listener_service(
            &mut server,
            service,
            &listeners,
            "proxy",
            &mut report,
            control.is_some(),
        )?
        .add_dependency(&hup);
    }
    if let Some(node) = admin_node {
        let node = Arc::new(node);
        for (index, listeners) in listener_groups(options.admin).enumerate() {
            let app = Arc::new(Control(
                Admin(reload.clone(), node.clone()),
                options.logs.access(ListenerLog::Admin),
                ListenerLog::Admin,
                options.ingress.admin,
                options.ingress.admin_access.clone(),
                http_options(
                    listeners[0].http2 && !listeners[0].tls,
                    options.ingress.admin,
                ),
            ));
            let mut service = http_service(
                format!("local admin {index}"),
                app,
                &listeners,
                &admin_certs,
                Arc::default(),
                &options.tls.admin,
                options.ingress.admin,
            )?;
            service.threads = Some(1);
            register_listener_service(
                &mut server,
                service,
                &listeners,
                "admin",
                &mut report,
                control.is_some(),
            )?
            .add_dependency(&hup);
        }
    }
    let status_enabled = !options.status.is_empty();
    if status_enabled {
        for (index, listeners) in listener_groups(options.status).enumerate() {
            let app = Arc::new(Control(
                Status(reload.clone()),
                options.logs.access(ListenerLog::Status),
                ListenerLog::Status,
                options.ingress.status,
                options.ingress.status_access.clone(),
                http_options(
                    listeners[0].http2 && !listeners[0].tls,
                    options.ingress.status,
                ),
            ));
            let mut service = http_service(
                format!("status {index}"),
                app,
                &listeners,
                &status_certs,
                Arc::default(),
                &options.tls.status,
                options.ingress.status,
            )?;
            service.threads = Some(1);
            register_listener_service(
                &mut server,
                service,
                &listeners,
                "status",
                &mut report,
                control.is_some(),
            )?
            .add_dependency(&hup);
        }
    }
    if report.enabled() {
        server
            .add_service(background_service("listener report", report))
            .add_dependency(&hup);
    }
    if let Some(control) = control {
        server
            .add_service(background_service(
                "process control",
                control.service(reload, shutdown, status_enabled)?,
            ))
            .add_dependency(&hup);
    }
    server.run(RunArgs {
        shutdown_signal: Box::new(shutdown_signal),
    });
    Ok(())
}

fn register_listener_service<A: ServerApp + Send + Sync + 'static>(
    server: &mut Server,
    service: Service<A>,
    listeners: &[Listener],
    kind: &str,
    report: &mut listener_report::ListenerReport,
    prebind: bool,
) -> anyhow::Result<ServiceHandle> {
    if prebind
        || report.enabled()
        || cfg!(target_os = "linux") && listeners.iter().any(|listener| listener.backlog.is_some())
    {
        let worker = worker::bind(vec![service], listeners)?
            .pop()
            .expect("one prebound service");
        report.record_http(kind, listeners, &worker)?;
        return Ok(server.add_service(worker));
    }
    Ok(server.add_service(service))
}

fn listener_groups(listeners: Vec<Listener>) -> impl Iterator<Item = Vec<Listener>> {
    let mut groups: [Vec<Listener>; 8] = std::array::from_fn(|_| Vec::new());
    for listener in listeners {
        let index = usize::from(listener.proxy_protocol) * 4
            + usize::from(listener.tls) * 2
            + usize::from(listener.http2);
        groups[index].push(listener);
    }
    groups.into_iter().filter(|group| !group.is_empty())
}

fn http_service<A: HttpListenerApp + Send + Sync + 'static>(
    name: String,
    app: Arc<A>,
    listeners: &[Listener],
    certificates: &[kyorux_config::CertificatePair],
    revision: Arc<arc_swap::ArcSwapOption<Revision>>,
    policy: &TlsPolicy,
    limits: HttpLimits,
) -> anyhow::Result<Service<HttpListener<A>>> {
    let tls = if listeners[0].tls {
        Some(
            tls::HttpTls::new(certificates.to_vec(), revision, listeners[0].http2, policy)
                .context("configuring HTTPS listener")?,
        )
    } else {
        None
    };
    let mut service = Service::new(
        name,
        HttpListener {
            app,
            tls,
            limits,
            metrics: None,
            proxy_protocol: listeners[0].proxy_protocol,
            error_pages: None,
        },
    );
    for listener in listeners {
        service.add_tcp_with_settings(&listener.address, listener.tcp_options());
    }
    Ok(service)
}

#[cfg(test)]
#[path = "../../kyorux-wasm/tests/support/mod.rs"]
mod wasm_test_guests;
