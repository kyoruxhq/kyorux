//! An immutable, ready-to-serve configuration revision: router, plugin
//! chains per route, entity store and upstream targets.

use std::cmp::Reverse;
use std::collections::HashMap;
use std::net::Ipv6Addr;
use std::sync::Arc;
use std::time::Duration;

use kyorux_config::{Config, ConfigError, Protocol, Uuid};
use kyorux_pdk::{DefaultsProfile, MemoryStore, PluginInstance, PluginScope, SharedDicts};
use kyorux_plugins::acme::{self, AcmeFactory};
use kyorux_plugins::proxy_cache::ProxyCacheFactory;
use kyorux_plugins::traces::{OPENTELEMETRY, ZIPKIN};
use kyorux_plugins::{ai, prometheus::Metrics};
use kyorux_router::{RouteSpec, Router, ServiceSpec, StreamRouter};
use serde_json::json;

use crate::balancer::Balancer;
use crate::plugin_call::call;
use crate::tls::Certificates;
use crate::trace::Exporters;

pub(crate) struct BuildError {
    pub(crate) config: ConfigError,
    diagnostic: String,
}

impl BuildError {
    fn root(message: String) -> Self {
        Self {
            config: ConfigError {
                path: "$".into(),
                message: message.clone(),
            },
            diagnostic: message,
        }
    }
}

/// The native registry for revision builds and plugin lookup.
pub(crate) fn plugin_factories<'a>(
    defaults: DefaultsProfile,
    metrics: Arc<Metrics>,
    proxy_cache: Arc<ProxyCacheFactory>,
    dicts: &Arc<kyorux_pdk::SharedDicts>,
    oauth2: Option<Arc<crate::postgres::OAuth2Store>>,
    folder: &'a kyorux_wasm::PluginSet,
) -> impl Iterator<Item = Arc<dyn kyorux_pdk::PluginFactory>> + use<'a> {
    kyorux_plugins::registry_with_metrics(defaults, metrics, proxy_cache, dicts)
        .into_iter()
        .chain(crate::log_plugins::factories(dicts))
        .chain(std::iter::once(Arc::new(crate::oauth2::Factory {
            defaults,
            store: oauth2,
        })
            as Arc<dyn kyorux_pdk::PluginFactory>))
        .chain(folder.factories())
}

/// A configured plugin ready to run.
pub struct ChainEntry {
    pub name: &'static str,
    pub priority: i32,
    pub instance: Arc<dyn PluginInstance>,
    pub(crate) tracker: bool,
    pub(crate) needs_service_response_headers: bool,
    pub(crate) needs_log_response_headers: bool,
    pub(crate) needs_log_serialization: bool,
    pub(crate) may_suspend_access: bool,
    pub(crate) request_body_limit: Option<usize>,
}

impl ChainEntry {
    pub(crate) fn new(
        name: &'static str,
        priority: i32,
        instance: Arc<dyn PluginInstance>,
    ) -> kyorux_pdk::PdkResult<Self> {
        Ok(Self {
            name,
            priority,
            tracker: false,
            needs_service_response_headers: call(name, "needs_service_response_headers", || {
                instance.needs_service_response_headers()
            })?,
            needs_log_response_headers: call(name, "needs_log_response_headers", || {
                instance.needs_log_response_headers()
            })?,
            needs_log_serialization: call(name, "needs_log_serialization", || {
                instance.needs_log_serialization()
            })?,
            may_suspend_access: call(name, "may_suspend_access", || instance.may_suspend_access())?,
            request_body_limit: call(name, "request_body_limit", || instance.request_body_limit())?,
            instance,
        })
    }
}

/// Where and how to reach a service.
pub struct Upstream {
    pub host: String,
    pub port: u16,
    pub tls: bool,
    pub(crate) grpc: bool,
    pub(crate) client_certificate: Option<Arc<pingora_core::utils::tls::CertKey>>,
    pub(crate) tls_roots: Option<Arc<pingora_core::protocols::tls::CaType>>,
    pub(crate) tls_pool_key: u64,
    pub(crate) stream_tls: Option<openssl::ssl::SslConnector>,
    pub(crate) http_tls: Option<openssl::ssl::SslConnector>,
    pub tls_verify: Option<bool>,
    pub tls_verify_depth: Option<u8>,
    pub connect_timeout: Duration,
    pub read_timeout: Duration,
    pub write_timeout: Duration,
    pub(crate) retries: u16,
    pub(crate) balancer: Option<Arc<Balancer>>,
    pub(crate) ai_http: Option<kyorux_pdk::client::HttpClient>,
}

/// (route, service, consumer) scope of a plugin entity.
type Scope = (Option<Uuid>, Option<Uuid>, Option<Uuid>);

fn scope_applies_to((r, s, _): Scope, route: Uuid, service: Option<Uuid>) -> bool {
    r.is_none_or(|r| r == route) && s.is_none_or(|s| Some(s) == service)
}

fn runs_in_http(protocols: &[Protocol]) -> bool {
    protocols.iter().any(|protocol| {
        matches!(
            protocol,
            Protocol::Http | Protocol::Https | Protocol::Grpc | Protocol::Grpcs
        )
    })
}

/// All configured instances of one plugin, resolved per request with
/// Kong's precedence (kong/runloop/plugins_iterator.lua `lookup_cfg`).
pub struct PluginSlot {
    pub name: &'static str,
    pub priority: i32,
    pub no_consumer: bool,
    configs: HashMap<Scope, Arc<ChainEntry>>,
}

impl PluginSlot {
    /// Most specific instance for the request, consumer scope first.
    pub fn resolve(
        &self,
        route: Uuid,
        service: Option<Uuid>,
        consumer: Option<Uuid>,
    ) -> Option<&Arc<ChainEntry>> {
        let consumer = consumer.filter(|_| !self.no_consumer);
        if self.configs.len() == 1 {
            let (&scope, entry) = self.configs.iter().next().expect("one configured scope");
            return (scope_applies_to(scope, route, service)
                && scope.2.is_none_or(|id| Some(id) == consumer))
            .then_some(entry);
        }
        let r = Some(route);
        let combos = [
            (r, service, consumer),
            (r, None, consumer),
            (None, service, consumer),
            (r, service, None),
            (None, None, consumer),
            (r, None, None),
            (None, service, None),
            (None, None, None),
        ];
        // With a missing id a combo collapses onto a later one, which keeps
        // the relative order lookup_cfg gets by skipping it.
        combos.iter().find_map(|k| self.configs.get(k))
    }

    /// Whether any instance could apply to this route and service.
    fn applies_to(&self, route: Uuid, service: Option<Uuid>) -> bool {
        self.configs
            .keys()
            .any(|&scope| scope_applies_to(scope, route, service))
    }
}

pub struct RouteInfo {
    /// `None` for routes without a service (answered by plugins or 503).
    pub service_id: Option<Uuid>,
    pub strip_path: bool,
    pub(crate) preserve_host: bool,
    pub(crate) request_buffering: bool,
    pub(crate) https_redirect: Option<u16>,
    pub(crate) grpc_requires_tls: Option<bool>,
    pub(crate) grpc_transcoding: bool,
    pub(crate) name: String,
    pub(crate) service_name: Option<String>,
    pub(crate) delegated: bool,
    pub(crate) ai_proxy: bool,
    pub(crate) oauth2: bool,
    pub(crate) exporters: Option<Exporters>,
    pub(crate) trace_route: Option<String>,
    /// Plugins that may run for this route, highest priority first.
    pub slots: Vec<Arc<PluginSlot>>,
}

pub(crate) struct StreamRoute {
    pub(crate) protocols: Vec<Protocol>,
    pub(crate) slots: Vec<Arc<PluginSlot>>,
}

pub struct Revision {
    pub(crate) limits: kyorux_pdk::ArgumentLimits,
    pub(crate) global_logs: Vec<Arc<ChainEntry>>,
    pub(crate) global_rewrites: Vec<Arc<ChainEntry>>,
    pub(crate) global_certificates: Vec<Arc<ChainEntry>>,
    pub(crate) tasks: kyorux_pdk::RevisionTasks,
    pub(crate) hash: String,
    pub(crate) folder_plugins: Arc<kyorux_wasm::PluginSet>,
    pub(crate) wasm_counter_namespaces: std::collections::HashSet<String>,
    pub(crate) document: Option<String>,
    pub(crate) export: Option<Arc<crate::hybrid::Export>>,
    pub(crate) admin: crate::control::Snapshot,
    pub(crate) admin_acme: Option<Arc<acme::Acme>>,
    pub(crate) env_vaults: Arc<std::collections::BTreeMap<String, Option<String>>>,
    pub(crate) prometheus_enabled: bool,
    pub(crate) tracker: bool,
    pub(crate) traces: bool,
    pub(crate) global_exporters: Option<Exporters>,
    pub(crate) certificates: Certificates,
    pub router: Router,
    pub(crate) stream_router: StreamRouter,
    pub(crate) stream_routes: HashMap<Uuid, StreamRoute>,
    pub(crate) stream_globals: Vec<Arc<ChainEntry>>,
    pub routes: HashMap<Uuid, RouteInfo>,
    pub upstreams: HashMap<Uuid, Upstream>,
    pub(crate) balancers: Vec<Arc<Balancer>>,
    pub entities: Arc<MemoryStore>,
    pub dicts: Arc<SharedDicts>,
}

pub(crate) fn protocol_name(p: Protocol) -> &'static str {
    match p {
        Protocol::Http => "http",
        Protocol::Https => "https",
        Protocol::Grpc => "grpc",
        Protocol::Grpcs => "grpcs",
        Protocol::Tcp => "tcp",
        Protocol::Tls => "tls",
        Protocol::TlsPassthrough => "tls_passthrough",
        Protocol::Udp => "udp",
    }
}

impl Revision {
    /// Builds a revision. Every unsupported or invalid item is reported.
    pub fn build(
        config: &Config,
        defaults: DefaultsProfile,
        dicts: Arc<SharedDicts>,
    ) -> Result<Self, Vec<String>> {
        Self::build_configured(
            config,
            defaults,
            dicts,
            false,
            &crate::RevisionSettings::default(),
        )
    }

    /// Builds a revision for an engine with a Lua sidecar.
    pub fn build_with_delegation(
        config: &Config,
        defaults: DefaultsProfile,
        dicts: Arc<SharedDicts>,
    ) -> Result<Self, Vec<String>> {
        Self::build_configured(
            config,
            defaults,
            dicts,
            true,
            &crate::RevisionSettings::default(),
        )
    }

    pub fn build_configured(
        config: &Config,
        defaults: DefaultsProfile,
        dicts: Arc<SharedDicts>,
        lua_sidecar: bool,
        settings: &crate::RevisionSettings,
    ) -> Result<Self, Vec<String>> {
        Self::build_with_metrics(
            config,
            defaults,
            dicts,
            (Arc::default(), Arc::default()),
            None,
            lua_sidecar,
            settings,
        )
        .map_err(|errors| errors.into_iter().map(|error| error.diagnostic).collect())
    }

    pub fn delegated_routes(&self) -> impl Iterator<Item = &str> {
        self.routes
            .values()
            .filter(|route| route.delegated)
            .map(|route| route.name.as_str())
    }

    pub(crate) fn build_with_metrics(
        config: &Config,
        defaults: DefaultsProfile,
        dicts: Arc<SharedDicts>,
        shared: (Arc<Metrics>, Arc<ProxyCacheFactory>),
        oauth2: Option<Arc<crate::postgres::OAuth2Store>>,
        lua_sidecar: bool,
        settings: &crate::RevisionSettings,
    ) -> Result<Self, Vec<BuildError>> {
        if !settings.pdk.env_vault
            && let Some(alias) = config.env_vaults().keys().next()
        {
            return Err(vec![BuildError::root(format!(
                "vaults.{alias}.name: vault 'env' is not enabled"
            ))]);
        }
        let mut errors = Vec::new();
        let folder = &settings.folder_plugins;
        let factories =
            plugin_factories(defaults, shared.0, shared.1, &dicts, oauth2.clone(), folder);
        #[cfg(test)]
        let factories = factories.chain(wire_tests::test_factories(config));
        let factories: HashMap<&'static str, _> = factories.map(|f| (f.name(), f)).collect();

        let mut tasks = kyorux_pdk::RevisionTasks::default();
        let mut acme = None;
        let mut admin_acme = None;
        let mut slots: HashMap<&'static str, PluginSlot> = HashMap::new();
        let mut stream_slots: HashMap<&'static str, PluginSlot> = HashMap::new();
        let mut tracker = false;
        let mut lua_scopes = Vec::new();
        let env_vaults = Arc::new(config.env_vaults().clone());
        for (i, p) in config.plugins().iter().enumerate() {
            let plugin_error = |field: &str, message: String| {
                let context = format!("plugins[{i}] ({})", p.name);
                let (path, diagnostic) = if field.is_empty() {
                    (p.declarative_path.clone(), format!("{context}: {message}"))
                } else {
                    (
                        format!("{}.{field}", p.declarative_path),
                        format!("{context}: {field}: {message}"),
                    )
                };
                BuildError {
                    config: ConfigError { path, message },
                    diagnostic,
                }
            };
            let from_folder = folder.contains(&p.name);
            if !from_folder
                && settings
                    .plugins
                    .as_ref()
                    .is_some_and(|plugins| !plugins.contains(&p.name))
            {
                errors.push(plugin_error(
                    "name",
                    format!("plugin '{}' not enabled", p.name),
                ));
                continue;
            }
            let scope_key = (p.route, p.service, p.consumer);
            let stream_protocols = p.protocols.iter().any(|p| p.is_stream());
            let stream_supported = matches!(
                p.name.as_str(),
                "ip-restriction"
                    | "prometheus"
                    | "http-log"
                    | "file-log"
                    | "tcp-log"
                    | "udp-log"
                    | "loggly"
                    | "datadog"
                    | "statsd"
                    | "syslog"
                    | ZIPKIN
            );
            let applies_in_stream = || {
                config.routes().iter().any(|r| {
                    r.protocols.iter().any(|p| p.is_stream())
                        && scope_applies_to(scope_key, r.id, r.service)
                })
            };
            if from_folder
                && (stream_protocols
                    || ((p.route.is_some() || p.service.is_some()) && applies_in_stream()))
            {
                errors.push(plugin_error(
                    "protocols",
                    format!(
                        "folder plugin '{}' cannot use stream protocols or apply to a stream route",
                        p.name
                    ),
                ));
                continue;
            }
            let Some(factory) = factories.get(p.name.as_str()) else {
                if p.enabled && (!lua_sidecar || (stream_protocols && applies_in_stream())) {
                    let message = "plugin not supported by the Rust engine yet";
                    errors.push(BuildError {
                        config: ConfigError {
                            path: format!("{}.name", p.declarative_path),
                            message: format!("{}: {message}", p.name),
                        },
                        diagnostic: format!("plugins[{i}] ({}): {message}", p.name),
                    });
                } else if p.enabled && runs_in_http(&p.protocols) {
                    lua_scopes.push((scope_key, p.name.as_str()));
                }
                continue;
            };
            let incompatible_scope = p.consumer.is_some() && factory.no_consumer();
            let nested_consumer =
                incompatible_scope && p.declarative_path.starts_with("consumers[");
            // Validate native schemas in sidecar mode even for disabled plugins.
            if !p.enabled
                && !nested_consumer
                && !lua_sidecar
                && !matches!(
                    p.name.as_str(),
                    acme::NAME
                        | "basic-auth"
                        | "oauth2"
                        | "ldap-auth"
                        | "session"
                        | "jwt"
                        | "kyorux-oidc"
                        | "http-log"
                        | "file-log"
                        | "tcp-log"
                        | "udp-log"
                        | "syslog"
                        | "loggly"
                        | "statsd"
                        | "datadog"
                        | "hmac-auth"
                        | "standard-webhooks"
                        | "response-transformer"
                        | "pre-function"
                        | "post-function"
                        | OPENTELEMETRY
                        | ZIPKIN
                )
            {
                continue;
            }
            if incompatible_scope && !nested_consumer {
                errors.push(plugin_error("consumer", "value must be null".into()));
                continue;
            }
            let stream_active = stream_protocols && stream_supported;
            let inactive_protocols = match p.name.as_str() {
                "acl"
                | "basic-auth"
                | "oauth2"
                | "ldap-auth"
                | "hmac-auth"
                | "standard-webhooks"
                | "response-transformer"
                | "ip-restriction"
                | "request-size-limiting"
                | "redirect"
                | "bot-detection"
                | "response-ratelimiting"
                | "kyorux-oidc" => p.protocols.is_empty(),
                acme::NAME
                | OPENTELEMETRY
                | ZIPKIN
                | "session"
                | "prometheus"
                | "proxy-cache"
                | "http-log"
                | "file-log"
                | "tcp-log"
                | "udp-log"
                | "syslog"
                | "loggly"
                | "statsd"
                | "datadog"
                | "pre-function"
                | "post-function" => !runs_in_http(&p.protocols),
                _ => false,
            };
            let scope = PluginScope {
                route_id: p.route.map(|u| u.to_string()),
                service_id: p.service.map(|u| u.to_string()),
                consumer_id: p
                    .consumer
                    .filter(|_| !nested_consumer)
                    .map(|u| u.to_string()),
            };
            let protocols: Vec<_> = p.protocols.iter().copied().map(protocol_name).collect();
            let mut configured_acme = None;
            let plugin = call(factory.name(), "build", || {
                settings.pdk.scope(|| {
                    kyorux_pdk::vault::with_env_vaults(env_vaults.clone(), || {
                        if p.name == acme::NAME {
                            AcmeFactory::build_instance(&p.config, scope, &dicts, Some(config)).map(
                                |instance| {
                                    configured_acme = Some(instance.clone());
                                    kyorux_pdk::PluginSupport::Native(instance)
                                },
                            )
                        } else {
                            factory.build_for_revision(
                                &p.config,
                                scope,
                                &p.id.to_string(),
                                &protocols,
                            )
                        }
                    })
                })
            })
            .unwrap_or_else(|error| {
                Err(vec![kyorux_pdk::ConfigError::new(
                    "config",
                    format!("{}: {error}", p.name),
                )])
            });
            if configured_acme.is_some() && !nested_consumer {
                admin_acme = configured_acme.clone();
            }
            match plugin {
                Ok(_) if nested_consumer => {
                    // The Lua declarative loader accepts nested records and its iterator omits them.
                    if p.enabled {
                        tracing::warn!(plugin = %p.name, path = %p.declarative_path, "consumer-scoped plugin is inactive");
                    }
                }
                Ok(_) if !p.enabled || (inactive_protocols && !stream_active) => {}
                Ok(kyorux_pdk::PluginSupport::Sidecar(reason)) => {
                    if !lua_sidecar {
                        errors.push(plugin_error("", format!("{reason} requires --lua-sidecar")));
                    } else if runs_in_http(&p.protocols) {
                        lua_scopes.push((scope_key, p.name.as_str()));
                    }
                }
                Ok(kyorux_pdk::PluginSupport::Native(instance)) => {
                    if let Err(e) = call(factory.name(), "init", || instance.init(&mut tasks))
                        .and_then(std::convert::identity)
                    {
                        let message = if matches!(e, kyorux_pdk::PdkError::PluginPanicked) {
                            format!("{}: {e}", p.name)
                        } else {
                            e.to_string()
                        };
                        errors.push(plugin_error("init", message));
                        continue;
                    }
                    if configured_acme.is_some() {
                        acme = configured_acme;
                    }
                    let entry = match ChainEntry::new(factory.name(), factory.priority(), instance)
                    {
                        Ok(mut entry) => {
                            entry.tracker =
                                p.name == "correlation-id" && p.config["generator"] == "tracker";
                            tracker |= entry.tracker;
                            Arc::new(entry)
                        }
                        Err(error) => {
                            errors.push(plugin_error("", format!("{}: {error}", p.name)));
                            continue;
                        }
                    };
                    for (enabled, slots) in [
                        (
                            !inactive_protocols
                                && (!stream_protocols || runs_in_http(&p.protocols)),
                            &mut slots,
                        ),
                        (stream_active, &mut stream_slots),
                    ] {
                        if enabled {
                            slots
                                .entry(factory.name())
                                .or_insert_with(|| PluginSlot {
                                    name: factory.name(),
                                    priority: factory.priority(),
                                    no_consumer: factory.no_consumer(),
                                    configs: HashMap::new(),
                                })
                                .configs
                                .insert(scope_key, entry.clone());
                        }
                    }
                }
                Err(errs) => {
                    errors.extend(errs.into_iter().map(|e| plugin_error(&e.path, e.message)))
                }
            }
        }

        let mut targets = HashMap::<_, Vec<_>>::new();
        for target in config.targets() {
            targets
                .entry(target.upstream)
                .or_default()
                .push(target.clone());
        }
        let health = Arc::new(crate::balancer::HealthStore::new(
            dicts.capacity("kong_healthchecks"),
        ));
        let mut balancers = HashMap::new();
        for upstream in config.upstreams() {
            let peers = targets.remove(&upstream.id).unwrap_or_default();
            let mut balancer = Balancer::new(upstream.clone(), peers, health.clone());
            let active = &upstream.healthchecks.active;
            if matches!(active.kind.as_str(), "https" | "grpcs")
                && (!active.healthy_interval.is_zero() || !active.unhealthy_interval.is_zero())
            {
                let identity = crate::upstream_tls::identity(config, upstream.client_certificate)
                    .or(settings.upstream_client_identity.as_deref());
                let connector = kyorux_pdk::ClientTrust::resolve(settings.pdk.tls.as_deref())
                    .map_err(anyhow::Error::msg)
                    .and_then(|trust| {
                        crate::upstream_tls::connector(
                            &trust.roots,
                            identity,
                            active.https_verify_certificate,
                            trust.depth,
                            active.kind == "grpcs",
                            trust.policy.as_ref(),
                        )
                    });
                match connector {
                    Ok(connector) => balancer.probe_tls = Some(connector),
                    Err(error) => errors.push(BuildError::root(format!(
                        "upstream '{}': active TLS probe: {error}",
                        upstream.name
                    ))),
                }
            }
            balancers.insert(upstream.name.as_str(), Arc::new(balancer));
        }

        let mut upstreams = HashMap::new();
        let mut service_specs = HashMap::new();
        let mut service_names = HashMap::new();
        let global_client_key = settings
            .upstream_client_identity
            .as_deref()
            .map(crate::upstream_tls::client_key);
        let mut client_keys = HashMap::new();
        let mut ca_lists = HashMap::new();
        for s in config.services() {
            let tls = match s.protocol {
                Protocol::Http
                | Protocol::Grpc
                | Protocol::Tcp
                | Protocol::Udp
                | Protocol::TlsPassthrough => false,
                Protocol::Https | Protocol::Grpcs | Protocol::Tls => true,
            };
            let ms = |v: u32| Duration::from_millis(u64::from(v));
            let balancer = balancers.get(s.host.as_str()).cloned();
            let certificate_id = s
                .client_certificate
                .or_else(|| balancer.as_ref().and_then(|b| b.config.client_certificate));
            let identity = crate::upstream_tls::identity(config, certificate_id);
            let custom_roots = s.ca_certificates.as_ref().and_then(|ids| {
                let mut ids = ids.clone();
                ids.sort_unstable();
                ids.dedup();
                if let Some(roots) = ca_lists.get(&ids) {
                    return Some(Arc::clone(roots));
                }
                match crate::upstream_tls::roots(config, &ids) {
                    Ok(roots) => {
                        ca_lists.insert(ids, roots.clone());
                        Some(roots)
                    }
                    Err(error) => {
                        errors.push(BuildError::root(format!(
                            "service '{}': ca_certificates: {error}",
                            s.name.as_deref().unwrap_or(&s.host)
                        )));
                        None
                    }
                }
            });
            let tls_roots = if s.tls_verify == Some(true) && custom_roots.is_none() {
                match crate::upstream_tls::system_roots() {
                    Ok(roots) => Some(roots),
                    Err(error) => {
                        errors.push(BuildError::root(format!(
                            "service '{}': TLS trust: {error}",
                            s.name.as_deref().unwrap_or(&s.host)
                        )));
                        None
                    }
                }
            } else {
                custom_roots
            };
            // Nginx defaults to one intermediate for an explicit service store.
            // Retain the existing system-store depth when no override is set.
            let tls_verify_depth = s.tls_verify_depth.or(s.ca_certificates.as_ref().map(|_| 1));
            let client_key = certificate_id
                .zip(identity)
                .map(|(id, pair)| {
                    Arc::clone(
                        client_keys
                            .entry(id)
                            .or_insert_with(|| crate::upstream_tls::client_key(pair)),
                    )
                })
                .or_else(|| global_client_key.clone());
            let grpc = matches!(s.protocol, Protocol::Grpc | Protocol::Grpcs);
            let policy = if grpc {
                settings.grpc_tls.as_ref()
            } else {
                settings.http_tls.as_ref()
            };
            let stream = s.protocol == Protocol::Tls;
            let custom_connector = stream || tls && policy.is_some();
            // Combine the flags with at most one unique key. Two would overlap.
            let mut tls_pool_key = if grpc { 1 << 16 } else { 0 };
            if s.ca_certificates.is_some()
                || certificate_id.is_some()
                || s.tls_verify.is_some()
                || s.tls_verify_depth.is_some()
                || custom_connector
            {
                tls_pool_key |= crate::upstream_tls::pool_key();
            }
            let connector = if custom_connector {
                let connector = crate::upstream_tls::connector(
                    tls_roots.as_deref().map_or(&[], |roots| roots.as_ref()),
                    identity.or(settings.upstream_client_identity.as_deref()),
                    s.tls_verify.unwrap_or(false),
                    tls_verify_depth.map(u32::from),
                    grpc,
                    if stream {
                        settings.stream_tls.as_ref()
                    } else {
                        policy
                    },
                );
                match connector {
                    Ok(connector) => Some(connector),
                    Err(error) => {
                        errors.push(BuildError::root(format!(
                            "service '{}': upstream TLS: {error}",
                            s.name.as_deref().unwrap_or(&s.host)
                        )));
                        None
                    }
                }
            } else {
                None
            };
            upstreams.insert(
                s.id,
                Upstream {
                    host: s.host.clone(),
                    port: s.port,
                    tls,
                    grpc,
                    client_certificate: client_key,
                    tls_roots,
                    tls_pool_key,
                    stream_tls: if stream { connector.clone() } else { None },
                    http_tls: if stream { None } else { connector },
                    tls_verify: s.tls_verify,
                    tls_verify_depth,
                    connect_timeout: ms(s.connect_timeout),
                    read_timeout: ms(s.read_timeout),
                    write_timeout: ms(s.write_timeout),
                    retries: s.retries,
                    balancer,
                    ai_http: None,
                },
            );
            service_names.insert(s.id, s.name.as_deref().unwrap_or(&s.host));
            service_specs.insert(
                s.id,
                (
                    s.enabled,
                    ServiceSpec {
                        id: s.id,
                        protocol: protocol_name(s.protocol).into(),
                        host: if (tls || s.protocol == Protocol::Grpc)
                            && s.host.parse::<Ipv6Addr>().is_ok()
                        {
                            format!("[{}]", s.host)
                        } else {
                            s.host.clone()
                        },
                        port: Some(s.port),
                        path: s.path.clone(),
                    },
                ),
            );
        }

        let prometheus_enabled =
            slots.contains_key("prometheus") || stream_slots.contains_key("prometheus");
        // A plugin with no consumer-scoped instances never needs the
        // authenticated consumer's UUID for configuration lookup.
        for slot in slots.values_mut() {
            slot.no_consumer |= slot.configs.keys().all(|scope| scope.2.is_none());
        }
        let slots: Vec<Arc<PluginSlot>> = slots.into_values().map(Arc::new).collect();
        let stream_slots: Vec<_> = stream_slots.into_values().map(Arc::new).collect();
        let mut stream_globals: Vec<_> = stream_slots
            .iter()
            .filter_map(|s| s.configs.get(&(None, None, None)))
            .cloned()
            .collect();
        stream_globals.sort_by_key(|e| Reverse(e.priority));
        // Routes without a service still need a target for the router.
        let no_service = ServiceSpec {
            id: Uuid::nil(),
            protocol: "http".into(),
            host: "localhost".into(),
            port: None,
            path: None,
        };
        let mut specs = Vec::new();
        let mut stream_specs = Vec::new();
        let mut stream_routes = HashMap::new();
        let mut routes = HashMap::new();
        for r in config.routes() {
            let service = match r.service {
                None => &no_service,
                Some(id) => match service_specs.get(&id) {
                    None => continue,             // service rejected above
                    Some((false, _)) => continue, // Kong does not route to disabled services
                    Some((true, spec)) => spec,
                },
            };
            let stream = r.protocols.iter().any(|p| p.is_stream());
            let matching_slots = if stream { &stream_slots } else { &slots };
            let mut route_slots: Vec<_> = matching_slots
                .iter()
                .filter(|slot| slot.applies_to(r.id, r.service))
                .cloned()
                .collect();
            let spec = RouteSpec {
                id: r.id,
                name: r.name.clone(),
                protocols: r
                    .protocols
                    .iter()
                    .map(|p| protocol_name(*p).into())
                    .collect(),
                hosts: r.hosts.clone(),
                methods: r.methods.clone(),
                paths: r.paths.clone(),
                headers: r.headers.clone(),
                regex_priority: r.regex_priority,
                strip_path: r.strip_path,
                preserve_host: r.preserve_host,
                path_handling: r.path_handling.clone(),
                expression: r.expression.clone(),
                priority: r.priority,
                created_at: r.created_at,
                snis: r.snis.clone(),
                sources: r.sources.clone(),
                destinations: r.destinations.clone(),
            };
            route_slots.sort_by(|a, b| b.priority.cmp(&a.priority).then(a.name.cmp(b.name)));
            if stream {
                stream_specs.push(spec);
                stream_routes.insert(
                    r.id,
                    StreamRoute {
                        protocols: r.protocols.clone(),
                        slots: std::mem::take(&mut route_slots),
                    },
                );
            } else {
                specs.push((spec, service.clone()));
            }
            let ai_proxy = route_slots.iter().any(|slot| slot.name == ai::PROXY);
            let sidecar = (!stream)
                .then(|| {
                    lua_scopes
                        .iter()
                        .find(|&&(scope, _)| scope_applies_to(scope, r.id, r.service))
                })
                .flatten();
            let delegated = sidecar.is_some();
            if let Some(&(_, sidecar_name)) = sidecar {
                for slot in route_slots.iter().filter(|slot| folder.contains(slot.name)) {
                    let route = r.name.clone().unwrap_or_else(|| r.id.to_string());
                    errors.push(BuildError::root(format!(
                        "route '{route}': folder plugin '{}' cannot run with plugin '{sidecar_name}' requiring the Lua sidecar",
                        slot.name
                    )));
                }
            }
            if ai_proxy
                && !delegated
                && let Some(upstream) = r.service.and_then(|id| upstreams.get_mut(&id))
                && upstream.ai_http.is_none()
            {
                use kyorux_pdk::client::{ClientConfig, HttpClient};
                let http = settings.pdk.scope(|| -> anyhow::Result<_> {
                    let config_options = ClientConfig {
                        connect_timeout: upstream.connect_timeout,
                        timeout: upstream.connect_timeout
                            + upstream.write_timeout
                            + upstream.read_timeout,
                        max_response_bytes: 100 * 1024 * 1024,
                        verify: upstream.tls_verify.unwrap_or(false),
                        verify_depth: upstream.tls_verify_depth.map(u32::from),
                        ..ClientConfig::default()
                    };
                    let explicit_ca = config
                        .services()
                        .iter()
                        .any(|s| Some(s.id) == r.service && s.ca_certificates.is_some());
                    if explicit_ca || upstream.client_certificate.is_some() {
                        let identity = upstream.client_certificate.as_ref().map(|cert| {
                            kyorux_config::CertificatePair {
                                leaf: cert.leaf().clone(),
                                chain: cert.intermediates().to_vec(),
                                key: cert.key().clone(),
                            }
                        });
                        let tls = crate::upstream_tls::connector(
                            upstream
                                .tls_roots
                                .as_deref()
                                .map_or(&[], |roots| roots.as_ref()),
                            identity.as_ref(),
                            config_options.verify,
                            config_options.verify_depth,
                            false,
                            settings.http_tls.as_ref(),
                        )?;
                        Ok(HttpClient::new_with_dns_and_tls(config_options, tls)?)
                    } else {
                        Ok(HttpClient::new_with_dns(config_options)?)
                    }
                });
                match http {
                    Ok(client) => upstream.ai_http = Some(client),
                    Err(error) => errors.push(BuildError::root(format!(
                        "ai-proxy service '{}': {error}",
                        upstream.host
                    ))),
                }
            }
            routes.insert(
                r.id,
                RouteInfo {
                    service_id: r.service,
                    strip_path: r.strip_path,
                    preserve_host: r.preserve_host,
                    request_buffering: r.request_buffering,
                    https_redirect: (!r.protocols.contains(&Protocol::Http)
                        && r.protocols.contains(&Protocol::Https))
                    .then_some(r.https_redirect_status_code),
                    grpc_requires_tls: if r.protocols.contains(&Protocol::Grpc) {
                        Some(false)
                    } else if r.protocols.contains(&Protocol::Grpcs) {
                        Some(true)
                    } else {
                        None
                    },
                    grpc_transcoding: route_slots.iter().any(|slot| {
                        matches!(
                            slot.name,
                            kyorux_plugins::grpc::GATEWAY_NAME | kyorux_plugins::grpc::WEB_NAME
                        )
                    }),
                    name: r.name.clone().unwrap_or_else(|| r.id.to_string()),
                    service_name: r
                        .service
                        .and_then(|id| service_names.get(&id))
                        .map(|name| (*name).to_owned()),
                    // Consumer identity can only be established during plugin execution.
                    delegated,
                    ai_proxy,
                    oauth2: route_slots.iter().any(|slot| slot.name == "oauth2"),
                    exporters: Exporters::from_names(route_slots.iter().map(|slot| slot.name)),
                    trace_route: r.paths.first().cloned(),
                    slots: route_slots,
                },
            );
        }
        let stream_router = StreamRouter::new(config.router_flavor(), stream_specs)
            .map_err(|e| errors.push(BuildError::root(e)));
        let router = Router::with_flavor(config.router_flavor(), specs).map_err(|e| {
            errors.push(BuildError::root(e));
        });

        let mut globals: Vec<_> = slots
            .iter()
            .filter_map(|s| s.configs.get(&(None, None, None)))
            .cloned()
            .collect();
        globals.sort_by_key(|e| Reverse(e.priority));
        let mut check = |entry: &ChainEntry, phase: &str, result: kyorux_pdk::PdkResult<bool>| {
            result.unwrap_or_else(|error| {
                errors.push(BuildError::root(format!(
                    "{}: {phase}: {error}",
                    entry.name
                )));
                false
            })
        };
        let global_rewrites: Vec<_> = globals
            .iter()
            .filter(|e| {
                check(
                    e,
                    "has_rewrite",
                    call(e.name, "has_rewrite", || e.instance.has_rewrite()),
                )
            })
            .cloned()
            .collect();
        let global_certificates = globals
            .iter()
            .filter(|e| {
                check(
                    e,
                    "has_certificate",
                    call(e.name, "has_certificate", || e.instance.has_certificate()),
                )
            })
            .cloned()
            .collect();
        let global_logs: Vec<_> = globals
            .into_iter()
            .filter(|entry| {
                entry.needs_log_serialization
                    || matches!(
                        entry.name,
                        OPENTELEMETRY | ZIPKIN | "pre-function" | "post-function"
                    )
            })
            .collect();
        let mut store = MemoryStore::with_key_auth_encryption(settings.key_auth_encryption.clone());
        let needs_route_service_entities = slots.iter().chain(&stream_slots).any(|slot| {
            slot.configs.values().any(|e| {
                e.needs_log_serialization
                    || check(
                        e,
                        "needs_route_service_entities",
                        call(e.name, "needs_route_service_entities", || {
                            e.instance.needs_route_service_entities()
                        }),
                    )
                    || (e.name == kyorux_plugins::request_termination::NAME
                        && check(
                            e,
                            "needs_request_body",
                            call(e.name, "needs_request_body", || {
                                e.instance.needs_request_body()
                            }),
                        ))
            })
        });
        if !global_rewrites.is_empty() && routes.values().any(|route| route.delegated) {
            errors.push(BuildError::root("pre-function/post-function: global rewrite cannot be combined with delegated HTTP routes".into()));
        }
        if needs_route_service_entities {
            for r in config.routes() {
                let mut entity = json!({
                    "id": r.id.to_string(), "name": r.name,
                    "service": r.service.map(|id| json!({"id":id.to_string()})),
                    "protocols": r.protocols.iter().map(|p| protocol_name(*p)).collect::<Vec<_>>(),
                    "paths": r.paths, "hosts": r.hosts, "methods": r.methods, "headers": r.headers,
                    "strip_path": r.strip_path, "preserve_host": r.preserve_host,
                    "regex_priority": r.regex_priority, "path_handling": r.path_handling,
                    "https_redirect_status_code": r.https_redirect_status_code,
                    "request_buffering": r.request_buffering, "response_buffering": r.response_buffering,
                    "tags": r.tags.as_deref().unwrap_or_default(), "created_at": r.created_at, "updated_at":r.updated_at,
                });
                if config.router_flavor() == kyorux_config::RouterFlavor::Expressions {
                    entity["expression"] = json!(r.expression);
                    entity["priority"] = json!(r.priority);
                }
                if !r.snis.is_empty() {
                    entity["snis"] = json!(r.snis);
                }
                for (field, values) in [("sources", &r.sources), ("destinations", &r.destinations)]
                {
                    if !values.is_empty() {
                        entity[field] = json!(
                            values
                                .iter()
                                .map(|value| json!({"ip": value.ip, "port": value.port}))
                                .collect::<Vec<_>>()
                        );
                    }
                }
                store.insert("routes", entity, &[]);
            }
            for s in config.services() {
                store.insert("services", json!({
                    "id": s.id.to_string(), "name":s.name, "protocol":protocol_name(s.protocol),
                    "host":s.host, "port":s.port, "path":s.path, "enabled":s.enabled, "retries":s.retries,
                    "connect_timeout":s.connect_timeout,"write_timeout":s.write_timeout,"read_timeout":s.read_timeout,
                    "tls_verify":s.tls_verify,"tls_verify_depth":s.tls_verify_depth,
                    "ca_certificates":s.ca_certificates, "client_certificate":s.client_certificate.map(|id| json!({"id": id})),
                    "tags":s.tags.as_deref().unwrap_or_default(), "created_at":s.created_at, "updated_at":s.updated_at,
                }), &[]);
            }
        }
        for c in config.consumers() {
            store.insert(
                "consumers",
                json!({"id": c.id.to_string(), "username": c.username, "custom_id": c.custom_id, "created_at":c.created_at, "updated_at":c.updated_at, "tags":c.tags}),
                &["username","custom_id"],
            );
        }
        if oauth2.is_none() && slots.iter().any(|slot| slot.name == "oauth2") {
            for (name, keys) in [
                ("oauth2_credentials", &["client_id"][..]),
                ("oauth2_tokens", &["access_token", "refresh_token"][..]),
                ("oauth2_authorization_codes", &["code"][..]),
            ] {
                for row in config.admin_rows(name) {
                    store.insert(name, row.clone(), keys);
                }
            }
        }
        for k in config.keyauth_credentials() {
            store.insert(
                "keyauth_credentials",
                json!({"id": k.id.to_string(), "key": k.key, "consumer": {"id": k.consumer.to_string()}, "ttl": k.expires_at}),
                &["key"],
            );
        }
        for credential in config.hmacauth_credentials() {
            store.insert(
                "hmacauth_credentials",
                json!({
                    "id": credential.id.to_string(),
                    "username": credential.username,
                    "secret": credential.secret,
                    "tags": credential.tags.as_deref().unwrap_or_default(),
                    "created_at": credential.created_at,
                    "consumer": {"id": credential.consumer.to_string()}
                }),
                &["username"],
            );
        }
        for credential in config.basicauth_credentials() {
            store.insert(
                "basicauth_credentials",
                json!({
                    "id": credential.id.to_string(),
                    "username": credential.username,
                    "password": credential.password_hash,
                    "consumer": {"id": credential.consumer.to_string()}
                }),
                &["username"],
            );
        }
        for secret in config.jwt_secrets() {
            store.insert(
                "jwt_secrets",
                json!({
                    "id": secret.id.to_string(),
                    "consumer": {"id": secret.consumer.to_string()},
                    "key": secret.key,
                    "secret": secret.secret,
                    "rsa_public_key": secret.rsa_public_key,
                    "algorithm": secret.algorithm,
                }),
                &["key"],
            );
        }
        // The DB-less DAO walks the consumer's ACL rows in primary key order.
        let mut acls: Vec<_> = config.acls().iter().collect();
        acls.sort_unstable_by_key(|acl| acl.id);
        for acl in acls {
            store.insert_acl_group(acl.consumer.to_string(), acl.group.clone());
        }

        if errors.is_empty() && router.is_ok() && stream_router.is_ok() && !stream_routes.is_empty()
        {
            for slot in &slots {
                if slot.configs.contains_key(&(None, None, None)) && folder.contains(slot.name) {
                    tracing::warn!(
                        plugin = slot.name,
                        "global folder plugin does not run on stream routes"
                    );
                }
            }
        }

        match (router, stream_router) {
            (Ok(router), Ok(stream_router)) if errors.is_empty() => Ok(Self {
                limits: settings.pdk.limits,
                global_exporters: Exporters::from_names(global_logs.iter().map(|entry| entry.name)),
                global_logs,
                global_rewrites,
                global_certificates,
                tasks,
                hash: String::new(),
                folder_plugins: folder.clone(),
                wasm_counter_namespaces: config
                    .plugins()
                    .iter()
                    .filter(|plugin| plugin.enabled && folder.contains(&plugin.name))
                    .map(|plugin| plugin.id.to_string())
                    .collect(),
                document: None,
                export: None,
                admin: Default::default(),
                admin_acme,
                env_vaults,
                prometheus_enabled,
                tracker,
                traces: slots
                    .iter()
                    .any(|slot| matches!(slot.name, OPENTELEMETRY | ZIPKIN)),
                certificates: Certificates::new(config, acme),
                router,
                stream_router,
                stream_routes,
                stream_globals,
                routes,
                upstreams,
                balancers: balancers.into_values().collect(),
                entities: Arc::new(store.with_cache(&dicts)),
                dicts,
            }),
            _ => Err(errors),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kyorux_pdk::EntityStore;

    #[test]
    fn env_vault_is_native_and_other_backends_fail_even_with_sidecar() {
        let config = r#"
_format_version: "3.0"
routes:
  - {name: api, paths: [/api]}
  - {name: web, paths: [/web]}
plugins:
  - name: kyorux-oidc
    route: api
    config: {issuer: "https://idp.test", audiences: [api]}
  - name: kyorux-oidc
    route: web
    config:
      issuer: https://idp.test
      auth_methods: [session, authorization_code]
      redirect_uri: https://app.test/web/callback
      client_id: web
      client_auth_method: none
      session_secret: "very long session secret for testing"
"#;
        let native = Config::parse(config).unwrap();
        let revision = Revision::build(&native, DefaultsProfile::Kyorux, Arc::default()).unwrap();
        assert_eq!(revision.delegated_routes().count(), 0);

        let vault = config.replace(
            "client_auth_method: none",
            r#"client_secret: "{vault://env/cargo-pkg-name}""#,
        );
        let valid = Config::parse(&vault).unwrap();
        let revision =
            Revision::build_with_delegation(&valid, DefaultsProfile::Kyorux, Arc::default())
                .unwrap();
        assert_eq!(revision.delegated_routes().count(), 0);

        let named = Config::parse(&format!(
            "{}\nvaults: [{{name: env, prefix: other, config: {{prefix: CARGO-PKG-}}}}]",
            vault.replace("env/cargo-pkg-name", "other/name")
        ))
        .unwrap();
        assert!(Revision::build(&named, DefaultsProfile::Kyorux, Arc::default()).is_ok());

        let bad = Config::parse(&vault.replace("env/", "other/")).unwrap();
        let err = Revision::build_with_delegation(&bad, DefaultsProfile::Kyorux, Arc::default())
            .err()
            .unwrap();
        assert!(
            err.iter()
                .any(|e| e.contains("client_secret") && e.contains("could not find vault (other)"))
        );
        let bad = Config::parse(&config.replace("very long session secret for testing", "short"))
            .unwrap();
        let err = Revision::build_with_delegation(&bad, DefaultsProfile::Kyorux, Arc::default())
            .err()
            .unwrap();
        assert!(err.iter().any(|e| e.contains("session_secret")));
    }

    #[test]
    fn delegates_enabled_unknown_plugins_by_scope() {
        let base = r#"
_format_version: "3.0"
services:
  - name: first
    url: http://127.0.0.1:9
    routes:
      - {name: a, paths: [/a]}
      - {name: b, paths: [/b]}
  - name: second
    url: http://127.0.0.1:9
    routes:
      - {name: c, paths: [/c]}
routes:
  - {name: d, paths: [/d]}
consumers:
  - {username: alice}
"#;
        for (fields, expected) in [
            ("", &["a", "b", "c", "d"][..]),
            (", service: first", &["a", "b"]),
            (", route: d", &["d"]),
            (", consumer: alice", &["a", "b", "c", "d"]),
            (", consumer: alice, service: first, route: b", &["b"]),
            (", service: second, route: b", &[]),
            (", enabled: false", &[]),
            (", protocols: []", &[]),
            (", protocols: [tcp]", &[]),
        ] {
            let config =
                Config::parse(&format!("{base}plugins: [{{name: custom-lua{fields}}}]\n")).unwrap();
            let revision =
                Revision::build_with_delegation(&config, DefaultsProfile::Kyorux, Arc::default())
                    .unwrap();
            let mut routes: Vec<_> = revision.delegated_routes().collect();
            routes.sort_unstable();
            assert_eq!(routes, expected, "{fields}");
        }
    }

    #[test]
    fn delegation_keeps_native_validation_and_requires_opt_in() {
        let config = Config::parse(
            r#"
_format_version: "3.0"
plugins:
  - name: custom-lua
  - name: request-termination
    config: {status_code: invalid}
"#,
        )
        .unwrap();
        let Err(without_sidecar) =
            Revision::build(&config, DefaultsProfile::Kyorux, Arc::default())
        else {
            panic!("unknown plugin should be rejected without a sidecar");
        };
        assert!(without_sidecar.iter().any(|e| e.contains("custom-lua")));
        let Err(with_sidecar) =
            Revision::build_with_delegation(&config, DefaultsProfile::Kyorux, Arc::default())
        else {
            panic!("invalid native plugin should be rejected with a sidecar");
        };
        assert_eq!(with_sidecar.len(), 1);
        assert!(with_sidecar[0].contains("request-termination"));
        assert!(with_sidecar[0].contains("status_code"));
    }

    #[test]
    fn jwt_credentials_are_indexed_only_in_their_revision() {
        let build = |key| {
            let config = Config::parse(&format!(
                r#"
_format_version: "3.0"
consumers:
  - username: member
    jwt_secrets:
      - key: {key}
        secret: jwt-revision-fixture
"#
            ))
            .unwrap();
            let revision = Revision::build(
                &config,
                DefaultsProfile::Kyorux,
                Arc::new(SharedDicts::new()),
            )
            .unwrap();
            let consumer = config.consumers()[0].id.to_string();
            let credential = revision
                .entities
                .select_by("jwt_secrets", "key", key)
                .unwrap();
            assert_eq!(credential["consumer"]["id"], consumer);
            revision
        };
        let current = build("new");
        let previous = build("old");
        assert!(
            current
                .entities
                .select_by("jwt_secrets", "key", "old")
                .is_none()
        );
        assert!(
            previous
                .entities
                .select_by("jwt_secrets", "key", "old")
                .is_some()
        );
        assert!(
            previous
                .entities
                .select_by("jwt_secrets", "key", "new")
                .is_none()
        );
    }

    #[test]
    fn most_specific_plugin_wins_and_chain_is_sorted() {
        let config = Config::parse(
            r#"
_format_version: "3.0"
services:
  - name: s
    url: http://127.0.0.1:9
    plugins:
      - name: rate-limiting
        config: {minute: 5}
    routes:
      - name: r
        paths: [/]
        plugins:
          - name: rate-limiting
            config: {minute: 1}
      - name: other
        paths: [/other]
plugins:
  - name: key-auth
"#,
        )
        .unwrap();
        let rev = Revision::build(
            &config,
            DefaultsProfile::Kyorux,
            Arc::new(SharedDicts::new()),
        )
        .unwrap();
        let route_id = |name: &str| {
            config
                .routes()
                .iter()
                .find(|r| r.name.as_deref() == Some(name))
                .unwrap()
                .id
        };
        let service = Some(config.services()[0].id);
        let resolve = |name: &str| {
            let info = &rev.routes[&route_id(name)];
            let names: Vec<_> = info.slots.iter().map(|s| s.name).collect();
            assert_eq!(names, vec!["key-auth", "rate-limiting"], "route {name}");
            info.slots[1]
                .resolve(route_id(name), service, None)
                .unwrap()
                .clone()
        };
        // The route-level instance is a different object from the service one.
        assert!(!Arc::ptr_eq(&resolve("r"), &resolve("other")));
    }

    #[test]
    fn consumer_scope_takes_precedence_like_lookup_cfg() {
        let config = Config::parse(
            r#"
_format_version: "3.0"
services:
  - name: s
    url: http://127.0.0.1:9
    routes:
      - name: r
        paths: [/]
consumers:
  - username: bob
plugins:
  - name: request-termination
    config: {status_code: 200, message: global}
  - name: request-termination
    route: r
    config: {status_code: 200, message: route}
  - name: request-termination
    consumer: bob
    config: {status_code: 200, message: consumer}
"#,
        )
        .unwrap();
        let rev = Revision::build(
            &config,
            DefaultsProfile::Kyorux,
            Arc::new(SharedDicts::new()),
        )
        .unwrap();
        let route = config.routes()[0].id;
        let service = Some(config.services()[0].id);
        let bob = Some(config.consumers()[0].id);
        let slot = &rev.routes[&route].slots[0];
        let get = |c| Arc::as_ptr(slot.resolve(route, service, c).unwrap());
        let by_scope = |r: Option<Uuid>, c: Option<Uuid>| Arc::as_ptr(&slot.configs[&(r, None, c)]);
        // Consumer beats route; without a consumer the route config wins.
        assert_eq!(get(bob), by_scope(None, bob));
        assert_eq!(get(None), by_scope(Some(route), None));
    }

    #[test]
    fn auth_plugins_reject_consumer_scope() {
        for enabled in [true, false] {
            let config = Config::parse(&format!(
                r#"
_format_version: '3.0'
consumers:
  - username: bob
plugins:
  - {{name: basic-auth, consumer: bob, enabled: {enabled}}}
  - {{name: jwt, consumer: bob, enabled: {enabled}}}
  - {{name: ldap-auth, consumer: bob, enabled: {enabled}}}
  - {{name: session, consumer: bob, enabled: {enabled}}}
  - {{name: hmac-auth, consumer: bob, enabled: {enabled}}}
  - {{name: standard-webhooks, consumer: bob, enabled: {enabled}}}
"#,
            ))
            .unwrap();
            let errors = Revision::build(
                &config,
                DefaultsProfile::Kyorux,
                Arc::new(SharedDicts::new()),
            )
            .err()
            .unwrap();
            assert_eq!(
                errors,
                [
                    "plugins[0] (basic-auth): consumer: value must be null",
                    "plugins[1] (jwt): consumer: value must be null",
                    "plugins[2] (ldap-auth): consumer: value must be null",
                    "plugins[3] (session): consumer: value must be null",
                    "plugins[4] (hmac-auth): consumer: value must be null",
                    "plugins[5] (standard-webhooks): consumer: value must be null",
                ]
            );
        }
    }

    #[test]
    fn nested_consumer_plugins_stay_inactive() {
        let config = Config::parse(
            r#"
_format_version: '3.0'
routes:
  - {name: ready, paths: [/ready]}
consumers:
  - username: bob
    plugins:
      - {name: acl, config: {allow: [staff]}}
      - {name: jwt}
"#,
        )
        .unwrap();
        let revision = Revision::build(&config, DefaultsProfile::Kyorux, Arc::default()).unwrap();
        assert!(revision.routes.values().all(|route| route.slots.is_empty()));
    }

    #[test]
    fn unsupported_items_are_all_reported() {
        let config = Config::parse(
            r#"
_format_version: "3.0"
services:
  - name: s
    url: https://example.com
    routes:
      - paths: [/]
plugins:
  - name: unknown-a
  - name: unknown-b
"#,
        )
        .unwrap();
        let errs = Revision::build(
            &config,
            DefaultsProfile::Kyorux,
            Arc::new(SharedDicts::new()),
        )
        .err()
        .unwrap();
        assert!(errs.iter().any(|e| e.contains("unknown-a")), "{errs:?}");
        assert!(errs.iter().any(|e| e.contains("unknown-b")), "{errs:?}");
    }
}

#[cfg(test)]
mod wire_tests;
