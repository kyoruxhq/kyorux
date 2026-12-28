//! Kong process configuration, separate from declarative entity schemas.

pub(crate) mod diagnostics;
mod listeners;
mod logging;
mod parse;
mod policy;
mod postgres;
mod validation;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use kyorux_config::RouterFlavor;
use kyorux_pdk::{BuildSettings, ClientTrust, DefaultsProfile, LuaMode};
use kyorux_proxy::{
    AdminAuth, ClusterOptions, ClusterProxy, ClusterTrust, ConfigSource, ControlPlaneOptions,
    DataPlaneOptions, DnsOptions, DnsRecord, EnabledHeaders, Keepalive, Listener, PluginFolder,
    PluginSet, RealIp, RevisionSettings, ServeOptions, StreamListener, TlsIdentity, load_ca,
};

use crate::NodeArgs;
pub(crate) use parse::Redactions;
use parse::{Settings, boolean, list};
use validation::validate;

const DEFAULT_PATHS: &[&str] = &["/etc/kong/kong.conf", "/etc/kong.conf"];
const BUNDLED_PLUGINS: &str = include_str!("../../../sdk/kyorux-plugin-check/bundled_plugins.txt");
const EMPTY_CONFIG: &str = "_format_version: '3.0'\n";
const FOLDER_PROPERTIES: &[&str] = &[
    "kyorux_plugin_dir",
    "kyorux_plugin_memory",
    "kyorux_plugin_cpu_ms",
    "kyorux_plugin_instances",
    "kyorux_plugin_http_allow",
    "kyorux_plugin_http_connect_timeout_ms",
    "kyorux_plugin_http_timeout_ms",
    "kyorux_plugin_http_calls",
    "kyorux_plugin_counter_entries",
    "kyorux_plugin_counter_size",
];
const SUPPORTED: &[&str] = &[
    "prefix",
    "log_level",
    "database",
    "declarative_config",
    "declarative_config_string",
    "proxy_listen",
    "stream_listen",
    "admin_listen",
    "status_listen",
    "nginx_main_worker_processes",
    "allow_debug_header",
    "ssl_cert",
    "ssl_cert_key",
    "admin_ssl_cert",
    "admin_ssl_cert_key",
    "status_ssl_cert",
    "status_ssl_cert_key",
    "client_ssl",
    "client_ssl_cert",
    "client_ssl_cert_key",
    "headers",
    "headers_upstream",
    "port_maps",
    "router_flavor",
    "kyorux_plugin_defaults",
    "kyorux_pre_auth_body_limit",
    "admin_gui_url",
    "kyorux_admin_auth",
    "kyorux_admin_allowed_hosts",
    "kyorux_admin_auth_token",
    "kyorux_admin_auth_tokens",
    "kyorux_admin_auth_tokens_file",
    "kyorux_admin_exposure",
    "kyorux_admin_audit_log",
    "kyorux_admin_audit_reads",
    "kyorux_credential_encryption",
    "kyorux_credential_encryption_key",
    "kyorux_credential_encryption_mode",
    "kyorux_credential_encryption_legacy_lookup",
    "role",
    "cluster_listen",
    "cluster_data_plane_purge_delay",
    "cluster_dp_labels",
    "cluster_ocsp",
    "cluster_rpc",
    "cluster_incremental_sync",
    "cluster_use_proxy",
    "proxy_server",
    "proxy_server_ssl_verify",
    "cluster_cjson",
    "cluster_control_plane",
    "cluster_cert",
    "cluster_cert_key",
    "cluster_ca_cert",
    "cluster_mtls",
    "cluster_allowed_common_names",
    "kyorux_cluster_allow_any_common_name",
    "cluster_server_name",
    "cluster_max_payload",
    "plugins",
    "vaults",
    "lua_package_path",
    "vault_env_prefix",
    "dns_resolver",
    "dns_hostsfile",
    "dns_order",
    "dns_cache_size",
    "dns_valid_ttl",
    "dns_stale_ttl",
    "dns_not_found_ttl",
    "dns_error_ttl",
    "new_dns_client",
    "resolver_address",
    "resolver_hosts_file",
    "resolver_family",
    "resolver_lru_cache_size",
    "resolver_valid_ttl",
    "resolver_stale_ttl",
    "resolver_error_ttl",
    "upstream_keepalive_pool_size",
    "upstream_keepalive_idle_timeout",
    "kyorux_upstream_keepalive_max_idle",
    "trusted_ips",
    "nginx_proxy_real_ip_header",
    "nginx_proxy_real_ip_recursive",
    "lua_ssl_trusted_certificate",
    "error_default_type",
    "error_template_html",
    "error_template_json",
    "error_template_xml",
    "error_template_plain",
    "lua_ssl_verify_depth",
    "tracing_instrumentations",
    "tracing_sampling_rate",
    "untrusted_lua",
    "untrusted_lua_sandbox_requires",
    "untrusted_lua_sandbox_environment",
];

pub struct Node {
    pub options: ServeOptions,
    pub unsupported: Vec<String>,
    pub warnings: Vec<String>,
    pub logs: [kyorux_proxy::node_log::LogConfig; 4],
    pub level: &'static str,
    pub explicit_level: bool,
    pub missing_system_bundle: bool,
}

pub fn resolve(
    args: NodeArgs,
    declarative: Option<PathBuf>,
    checking: bool,
    redactions: &mut Redactions,
) -> Result<Node, String> {
    let legacy_cli = (declarative.is_some()
        || args.role.is_some()
        || args.listen.is_some()
        || args.stream_listen.is_some()
        || args.listen_ssl.is_some())
        && args.role.as_deref() != Some("control_plane");
    let settings = load_settings(args.conf.as_deref(), legacy_cli)?;
    resolve_settings(settings, args, declarative, checking, redactions)
}

pub fn conf_path(conf: Option<&Path>) -> Option<&Path> {
    conf.or_else(|| {
        DEFAULT_PATHS
            .iter()
            .map(Path::new)
            .find(|path| path.exists())
    })
}

pub fn kong_process_settings(
    conf: Option<&Path>,
    cli_prefix: Option<&Path>,
) -> Result<(PathBuf, bool), String> {
    let settings = load_settings(conf, false)?;
    let prefix = cli_prefix
        .map(Path::to_path_buf)
        .unwrap_or_else(|| prefix(&settings));
    let daemon = match settings.get("nginx_main_daemon") {
        "on" => true,
        "off" => false,
        _ => return Err("nginx_daemon must be 'on' or 'off'".into()),
    };
    Ok((
        std::path::absolute(prefix).map_err(|error| error.to_string())?,
        daemon,
    ))
}

fn load_settings(conf: Option<&Path>, legacy_cli: bool) -> Result<Settings, String> {
    let text = conf_path(conf)
        .map(|path| {
            std::fs::read_to_string(path).map_err(|error| {
                if error.kind() == std::io::ErrorKind::NotFound {
                    format!("no file at: {}", path.display())
                } else {
                    format!("could not load config file: {}: {error}", path.display())
                }
            })
        })
        .transpose()?;
    let mut env = Vec::new();
    for (name, value) in std::env::vars_os() {
        let Ok(name) = name.into_string() else {
            continue;
        };
        if !name.starts_with("KONG_") {
            continue;
        }
        match value.into_string() {
            Ok(value) => env.push((name, value)),
            // Dropping a malformed security setting could silently disable authentication.
            Err(_)
                if name.starts_with("KONG_CLUSTER_")
                    || name == "KONG_ROLE"
                    || name.starts_with("KONG_KYORUX_ADMIN_")
                    || name.starts_with("KONG_KYORUX_PLUGIN_")
                    || name.starts_with("KONG_KYORUX_CREDENTIAL_ENCRYPTION") =>
            {
                return Err(format!("{name} must be valid UTF-8"));
            }
            Err(_) => {}
        }
    }
    Ok(Settings::merge(
        text.as_deref().unwrap_or_default(),
        text.is_some(),
        legacy_cli,
        env,
    ))
}

fn resolve_settings(
    mut settings: Settings,
    args: NodeArgs,
    declarative: Option<PathBuf>,
    checking: bool,
    redactions: &mut Redactions,
) -> Result<Node, String> {
    let mut supported = SUPPORTED.to_vec();
    supported.extend(postgres::PROPERTIES);
    supported.extend(logging::PROPERTIES);
    supported.extend(FOLDER_PROPERTIES);
    if declarative.is_some() && !settings.has("database") {
        settings.set("database", "off");
    }
    for (key, value) in [
        ("router_flavor", args.router_flavor),
        ("kyorux_plugin_defaults", args.plugin_defaults),
        ("headers", args.headers),
        ("stream_listen", args.stream_listen),
        ("role", args.role),
        ("cluster_control_plane", args.cluster_control_plane),
        ("cluster_mtls", args.cluster_mtls),
        ("cluster_listen", args.cluster_listen),
        ("cluster_server_name", args.cluster_server_name),
        ("log_level", args.log_level),
    ] {
        if let Some(value) = value {
            settings.set(key, value);
        }
    }
    for (key, value) in [
        ("admin_listen", args.admin_listen),
        ("status_listen", args.status_listen),
    ] {
        if let Some(value) = value {
            settings.set(key, value);
        }
    }
    for (key, value) in [
        ("prefix", args.prefix),
        ("declarative_config", declarative.clone()),
        ("ssl_cert", args.ssl_cert),
        ("ssl_cert_key", args.ssl_cert_key),
        ("cluster_cert", args.cluster_cert),
        ("cluster_cert_key", args.cluster_cert_key),
        ("cluster_ca_cert", args.cluster_ca_cert),
    ] {
        if let Some(path) = value {
            settings.set(key, path.to_string_lossy().into_owned());
        }
    }
    if let Some(threads) = args.threads {
        settings.set("nginx_main_worker_processes", threads.max(1).to_string());
    }
    if let Some(daemon) = args.kong_daemon {
        settings.set("nginx_main_daemon", if daemon { "on" } else { "off" });
        supported.push("nginx_main_daemon");
    }
    if let Some(timeout) = args.db_timeout {
        settings.set("pg_timeout", (timeout.as_secs_f64() * 1000.0).to_string());
    }

    supported.extend(policy::PROPERTIES);
    let mut pdk = vault_settings(&settings)?;
    let mut admin_configuration = if checking {
        BTreeMap::new()
    } else {
        settings.admin_configuration(&supported)
    };
    settings.resolve_vaults(&pdk, &supported, redactions)?;
    pdk.env_prefix = optional(settings.get("vault_env_prefix")).map(str::to_owned);
    validate(&settings)?;
    wasm_settings(&settings, &mut pdk)?;
    pdk.lua.mode = match settings.get("untrusted_lua") {
        "off" => LuaMode::Off,
        "on" => LuaMode::On,
        _ => LuaMode::Sandbox,
    };
    pdk.lua.requires = list(settings.get("untrusted_lua_sandbox_requires"))
        .map(str::to_owned)
        .collect();
    pdk.lua.environment = list(settings.get("untrusted_lua_sandbox_environment"))
        .map(str::to_owned)
        .collect();
    pdk.lua.plugins = list(settings.get("plugins")).map(str::to_owned).collect();
    kyorux_proxy::validate_lua_settings(&pdk.lua)?;
    let key_auth_encryption = if boolean(settings.get("kyorux_credential_encryption")) {
        if settings.get("database") != "postgres" {
            return Err("kyorux_credential_encryption requires database = postgres".into());
        }
        Some(Arc::new(kyorux_pdk::KeyAuthEncryption::new(
            optional(settings.get("kyorux_credential_encryption_key")),
            settings.get("kyorux_credential_encryption_mode"),
            boolean(settings.get("kyorux_credential_encryption_legacy_lookup")),
        )?))
    } else {
        None
    };
    let tokens_file = optional(settings.get("kyorux_admin_auth_tokens_file")).map(Path::new);
    let mut admin_auth = AdminAuth::load(
        boolean(settings.get("kyorux_admin_auth")),
        list(settings.get("kyorux_admin_auth_tokens")),
        tokens_file,
        optional(settings.get("kyorux_admin_auth_token")),
        list(settings.get("admin_gui_url")),
    )?;
    admin_auth.configure_tokenless(list(settings.get("kyorux_admin_allowed_hosts")))?;
    if !checking
        && let Some(file) = tokens_file
        && !file.is_absolute()
        && !admin_configuration["kyorux_admin_auth_tokens_file"].starts_with("{vault://")
    {
        let path =
            std::path::absolute(file).map_err(|e| format!("kyorux_admin_auth_tokens_file: {e}"))?;
        admin_configuration.insert(
            "kyorux_admin_auth_tokens_file".into(),
            path.to_string_lossy().into_owned(),
        );
    }
    pdk.error_default_type = settings.get("error_default_type").into();
    let limit = |name| settings.number(name).unwrap_or(100.0) as usize;
    pdk.limits = kyorux_pdk::ArgumentLimits {
        request_headers: limit("lua_max_req_headers"),
        response_headers: limit("lua_max_resp_headers"),
        query: limit("lua_max_uri_args"),
        post: limit("lua_max_post_args"),
    };
    use kyorux_pdk::errors::{ErrorTemplates, TEMPLATE_PROPERTIES};
    let mut warnings = BTreeSet::new();
    let templates = ErrorTemplates::load(
        TEMPLATE_PROPERTIES.map(|name| settings.get(name)),
        |warning| {
            warnings.insert(warning);
        },
    );
    let error_templates = (!templates.is_empty()).then(|| Arc::new(templates));
    let (trust, missing_system_bundle) = client_trust(&settings, &mut warnings)?;
    pdk.tls = settings.node_mode.then(|| Arc::new(trust));

    let admin = listeners::parse(&mut settings, "admin_listen")?;
    let status = listeners::parse(&mut settings, "status_listen")?;
    let status_identity = identities(
        &settings,
        "status_ssl",
        status.iter().any(|listener| listener.tls),
        &prefix(&settings),
    )?;

    let http_cli = args.listen;
    let tls_cli = args.listen_ssl;
    let mut proxy = if http_cli.is_some() && tls_cli.is_some()
        || !settings.node_mode && http_cli.is_some() && !settings.has("proxy_listen")
    {
        Vec::new()
    } else {
        listeners::parse(&mut settings, "proxy_listen")?
    };
    let cli_tls = tls_cli.as_deref().is_some_and(|input| input != "off");
    for (value, tls) in [(http_cli, false), (tls_cli, true)] {
        if let Some(value) = value {
            proxy.retain(|listener| listener.tls != tls);
            let (mut explicit, partial) = listeners::parse_listeners("proxy_listen", &value)?;
            if partial {
                settings.warn("proxy_listen");
            }
            for listener in &mut explicit {
                listener.tls = tls;
                listener.reuseport = true;
            }
            proxy.extend(explicit);
        }
    }
    let mut addresses = BTreeSet::new();
    for listener in &proxy {
        if !addresses.insert(&listener.address) {
            return Err(format!(
                "proxy_listen: duplicate address {}",
                listener.address
            ));
        }
    }

    let mut stream = StreamListener::parse_list(settings.get("stream_listen"))
        .map_err(|error| format!("{error:#}"))?;
    let cluster = cluster(&mut settings, &proxy, &admin, pdk.tls.as_deref())?;
    let data_plane = matches!(cluster, Some(ClusterOptions::DataPlane(_)));
    if matches!(cluster, Some(ClusterOptions::ControlPlane(_))) {
        proxy.clear();
        stream.clear();
    }
    let prefix = prefix(&settings);
    let logs = logging::logs(&settings, &prefix, args.docker_logs)?;
    let shared_dict_sizes = logging::dict_sizes(&settings)?;
    let proxy_identity = identities(
        &settings,
        "ssl",
        proxy.iter().any(|listener| listener.tls) || stream.iter().any(StreamListener::tls),
        &prefix,
    )?;
    if cli_tls && proxy_identity.is_empty() && !settings.node_mode {
        return Err("--listen-ssl requires --ssl-cert and --ssl-cert-key".into());
    }
    let admin_identity = identities(
        &settings,
        "admin_ssl",
        admin.iter().any(|listener| listener.tls),
        &prefix,
    )?;
    validate_admin_gui_identities(&settings, &prefix)?;
    let database_off = settings.get("database") == "off";
    let postgres = (!database_off)
        .then(|| postgres::resolve(&settings))
        .transpose()?;
    let mut admin = if data_plane { vec![] } else { admin };
    if !checking {
        let audit = settings.get("kyorux_admin_audit_log");
        if admin_auth.enabled()
            && matches!(audit, "/dev/stdout" | "/dev/stderr")
            && settings.get("nginx_main_daemon") == "on"
        {
            return Err(format!(
                "kyorux_admin_audit_log = {audit} requires nginx_daemon = off (with a daemonized nginx the audit log would be lost)"
            ));
        }
        listeners::admin_exposure(
            &mut admin,
            admin_auth.enabled(),
            settings.get("kyorux_admin_exposure"),
            redactions,
        )?;
        if !admin.is_empty() {
            admin_auth.open_audit(
                &prefix,
                audit,
                boolean(settings.get("kyorux_admin_audit_reads")),
            )?;
        }
    }
    let client_ssl_enabled = boolean(settings.get("client_ssl"));
    let client_ssl = if client_ssl_enabled {
        identity(&settings, "client_ssl")?.or_else(|| default_identity(&prefix, "kong-default"))
    } else {
        None
    };

    if postgres.is_some() && args.state_dir.is_some() {
        return Err("--state-dir is unsupported with database = postgres".into());
    }
    // Kong ignores configured declarative sources in traditional DB mode.
    let config = if postgres.is_some() && !checking {
        if declarative.is_some() {
            return Err("--config requires database = off".into());
        }
        None
    } else {
        declarative
            .or_else(|| optional(settings.get("declarative_config")).map(PathBuf::from))
            .map(ConfigSource::File)
            .or_else(|| {
                optional(settings.get("declarative_config_string"))
                    .map(|doc| ConfigSource::Inline(doc.into()))
            })
            .or_else(|| {
                (settings.node_mode && cluster.is_none() && !checking && database_off)
                    .then(|| ConfigSource::Inline(EMPTY_CONFIG.into()))
            })
    };
    if config.is_none() && cluster.is_none() && !settings.node_mode {
        return Err(if checking {
            "--file or --conf is required"
        } else {
            "--config is required unless --role data_plane"
        }
        .into());
    }
    let state_dir = args
        .state_dir
        .or_else(|| (settings.node_mode && data_plane).then_some(prefix));

    let headers = EnabledHeaders::parse(settings.get("headers"))?;
    if settings
        .list("headers")
        .iter()
        .any(|token| token.eq_ignore_ascii_case("x-kong-upstream-status"))
    {
        settings.warn("headers");
    }
    let upstream_header_list = settings.list("headers_upstream");
    for &token in &upstream_header_list {
        if token != "off" && !token.eq_ignore_ascii_case("x-kong-request-id") {
            return Err(format!("headers_upstream: invalid entry '{token}'"));
        }
    }
    let upstream_request_id = upstream_header_list.first() != Some(&"off")
        && upstream_header_list
            .iter()
            .any(|token| token.eq_ignore_ascii_case("x-kong-request-id"));

    let router_flavor = match settings.get("router_flavor") {
        "traditional" => RouterFlavor::Traditional,
        "expressions" => RouterFlavor::Expressions,
        _ => RouterFlavor::TraditionalCompatible,
    };
    let defaults = if settings.get("kyorux_plugin_defaults") == "kong" {
        DefaultsProfile::Kong
    } else {
        DefaultsProfile::Kyorux
    };
    let level = match settings.get("log_level") {
        "debug" => "debug",
        "info" => "info",
        "notice" | "warn" => "warn",
        "error" => "error",
        _ => "off",
    };
    let explicit_level = settings.node_mode || settings.has("log_level");
    let sampling = settings.number("tracing_sampling_rate").unwrap_or(0.01);
    let instrumentation =
        kyorux_proxy::tracing_settings(settings.get("tracing_instrumentations"), sampling)
            .map_err(|error| error.to_string())?;
    if settings
        .list("tracing_instrumentations")
        .contains(&"http_client")
    {
        settings.warn("tracing_instrumentations");
    }
    let dns = dns(&mut settings)?;
    let port_maps = port_maps(&settings)?;
    let keepalive = keepalive(&settings);
    let real_ip = real_ip(&mut settings)?;
    if real_ip.proxy_protocol && !proxy.iter().any(|listener| listener.proxy_protocol) {
        settings.warn("nginx_proxy_real_ip_header");
    }
    let threads = workers(&mut settings);
    let plugin_folder = plugin_folder(&settings)?;
    let folder_plugins = read_folder(plugin_folder.as_ref())?;
    let plugins = settings
        .node_mode
        .then(|| enabled(settings.get("plugins"), BUNDLED_PLUGINS.lines()));
    if let Some(vaults) = &pdk.custom_vaults {
        supported.extend(vaults.properties().iter().map(String::as_str));
    }
    let pre_auth_body_limit = settings
        .get("kyorux_pre_auth_body_limit")
        .parse::<usize>()
        .ok()
        .filter(|value| (1..=kyorux_pdk::body::CLIENT_MAX_BODY_SIZE).contains(value))
        .ok_or("kyorux_pre_auth_body_limit must be an integer from 1 to 104857600 bytes")?;
    let (ingress, tls) = policy::resolve(&settings, &mut warnings)?;
    let http_tls = policy::client(&settings, "proxy", "http", "proxy", &mut warnings)?;
    let grpc_tls = policy::client(&settings, "proxy", "http", "grpc", &mut warnings)?;
    let stream_tls = policy::client(&settings, "sproxy", "stream", "proxy", &mut warnings)?;
    let unsupported = settings.finish(&supported);
    if postgres.is_some()
        && let Some(key) = unsupported.iter().find(|key| key.starts_with("pg_"))
    {
        return Err(format!("{key}: unsupported PostgreSQL property"));
    }
    let options = ServeOptions {
        ingress,
        error_templates,
        tls,
        pre_auth_body_limit: Some(pre_auth_body_limit),
        config,
        logs: Default::default(),
        shared_dict_sizes,
        cluster,
        postgres,
        state_dir,
        proxy,
        stream,
        admin,
        admin_configuration,
        admin_auth,
        status,
        proxy_identity,
        admin_identity,
        status_identity,
        client_ssl,
        client_ssl_enabled,
        lua_sidecar: args.lua_sidecar,
        defaults,
        router_flavor,
        headers,
        upstream_request_id,
        port_maps,
        threads,
        dns,
        keepalive,
        real_ip,
        instrumentation,
        revision: Arc::new(RevisionSettings {
            plugins,
            plugin_folder,
            folder_plugins,
            http_tls,
            grpc_tls,
            stream_tls,
            pdk,
            key_auth_encryption,
            upstream_client_identity: None,
        }),
    };
    Ok(Node {
        options,
        unsupported,
        warnings: warnings.into_iter().collect(),
        logs,
        level,
        explicit_level,
        missing_system_bundle,
    })
}

pub fn migration_settings(
    conf: Option<&Path>,
    cli_prefix: Option<&Path>,
    db_timeout: Option<Duration>,
    redactions: &mut Redactions,
    loaded: Option<&PluginSet>,
) -> Result<
    (
        Option<kyorux_proxy::PostgresEndpoint>,
        ClientTrust,
        BTreeSet<String>,
    ),
    String,
> {
    let mut settings = load_settings(conf, false)?;
    if let Some(path) = cli_prefix {
        settings.set("prefix", path.to_string_lossy().into_owned());
    }
    let path = prefix(&settings);
    if path.exists() && !path.is_dir() {
        return Err(format!("{} is not a directory", path.display()));
    }
    let mut vault = vault_settings(&settings)?;
    let mut supported = postgres::PROPERTIES.to_vec();
    supported.extend(FOLDER_PROPERTIES);
    supported.extend([
        "lua_ssl_trusted_certificate",
        "lua_ssl_verify_depth",
        "lua_package_path",
        "vaults",
        "vault_env_prefix",
    ]);
    settings.resolve_vaults(&vault, &supported, redactions)?;
    if let Some(timeout) = db_timeout {
        settings.set("pg_timeout", (timeout.as_secs_f64() * 1000.0).to_string());
    }
    validate(&settings)?;
    wasm_settings(&settings, &mut vault)?;
    let primary = (settings.get("database") == "postgres")
        .then(|| postgres::endpoint(&settings, false))
        .transpose()?;
    let (trust, _) = client_trust(&settings, &mut BTreeSet::new())?;
    let folder = plugin_folder(&settings)?;
    let scanned;
    let loaded = match loaded {
        Some(loaded) => loaded,
        None => {
            scanned = read_folder(folder.as_ref())?;
            &scanned
        }
    };
    let mut plugins = enabled(settings.get("plugins"), BUNDLED_PLUGINS.lines());
    if let Some(name) = plugins.iter().find(|name| {
        !loaded.contains(name) && !BUNDLED_PLUGINS.lines().any(|plugin| plugin == *name)
    }) {
        return Err(format!(
            "plugins: migrations for plugin '{name}' are unsupported"
        ));
    }
    if let Some(key) = settings
        .finish(&supported)
        .into_iter()
        .find(|key| key.starts_with("pg_") || key.starts_with("kyorux_pg_"))
    {
        return Err(format!("{key}: unsupported PostgreSQL property"));
    }
    // Folder plugins use the core plugins table and have no SQL migrations.
    plugins.retain(|name| !loaded.contains(name));
    Ok((primary, trust, plugins))
}

fn client_trust(
    settings: &Settings,
    warnings: &mut BTreeSet<String>,
) -> Result<(ClientTrust, bool), String> {
    let values = settings.list("lua_ssl_trusted_certificate");
    let mut roots = Vec::new();
    let missing_system_bundle = if values.contains(&"system") {
        let system = ClientTrust::system()
            .map_err(|e| format!("lua_ssl_trusted_certificate = system: {e}"))?;
        roots.clone_from(&system.roots);
        roots.is_empty()
    } else {
        false
    };
    for value in values.iter().copied().filter(|&value| value != "system") {
        let bundle = load_ca(Path::new(value))
            .map_err(|_| "lua_ssl_trusted_certificate: failed loading certificate".to_string())?;
        for root in bundle {
            if !roots.contains(&root) {
                roots.push(root);
            }
        }
    }
    let trust = ClientTrust {
        policy: policy::client(settings, "http", "http", "lua", warnings)?,
        roots,
        depth: settings.number("lua_ssl_verify_depth").and_then(to_u32),
    };
    Ok((trust, missing_system_bundle))
}

fn prefix(settings: &Settings) -> PathBuf {
    PathBuf::from(settings.get("prefix"))
}

fn validate_admin_gui_identities(settings: &Settings, prefix: &Path) -> Result<(), String> {
    let listeners =
        listeners::parse_listeners("admin_gui_listen", settings.get("admin_gui_listen"))?.0;
    for identity in identities(
        settings,
        "admin_gui_ssl",
        listeners.iter().any(|listener| listener.tls),
        prefix,
    )? {
        identity
            .validate("admin_gui_ssl")
            .map_err(|error| error.to_string())?;
    }
    Ok(())
}

fn optional(value: &str) -> Option<&str> {
    (!value.is_empty()).then_some(value)
}

fn vault_settings(settings: &Settings) -> Result<BuildSettings, String> {
    let mut names = enabled(settings.get("vaults"), ["env"]);
    let env_vault = names.remove("env");
    let lua = kyorux_pdk::LuaSettings {
        requires: list(settings.get("untrusted_lua_sandbox_requires"))
            .map(str::to_owned)
            .collect(),
        environment: list(settings.get("untrusted_lua_sandbox_environment"))
            .map(str::to_owned)
            .collect(),
        ..Default::default()
    };
    let custom_vaults = kyorux_proxy::load_vaults(
        names,
        settings.get("lua_package_path").to_owned(),
        lua,
        settings.vault_properties(),
    )?;
    Ok(BuildSettings {
        env_vault,
        env_prefix: optional(settings.get("vault_env_prefix")).map(str::to_owned),
        custom_vaults,
        ..Default::default()
    })
}

fn wasm_settings(settings: &Settings, pdk: &mut BuildSettings) -> Result<(), String> {
    let positive = |name| {
        settings
            .get(name)
            .parse::<usize>()
            .ok()
            .filter(|n| *n > 0)
            .ok_or_else(|| format!("{name} must be a positive integer"))
    };
    let allow = settings.get("kyorux_plugin_http_allow");
    kyorux_proxy::PluginHttpAllow::parse(allow)
        .map_err(|error| format!("kyorux_plugin_http_allow: {error}"))?;
    pdk.wasm_http_allow = allow.to_owned();
    pdk.wasm_http_connect_timeout =
        Duration::from_millis(positive("kyorux_plugin_http_connect_timeout_ms")? as u64);
    pdk.wasm_http_timeout =
        Duration::from_millis(positive("kyorux_plugin_http_timeout_ms")? as u64);
    pdk.wasm_http_calls = positive("kyorux_plugin_http_calls")?;
    pdk.wasm_counter_entries = positive("kyorux_plugin_counter_entries")?;
    logging::size(
        "kyorux_plugin_counter_size",
        settings.get("kyorux_plugin_counter_size"),
    )?;
    Ok(())
}

fn plugin_folder(settings: &Settings) -> Result<Option<PluginFolder>, String> {
    let limits = validation::plugin_limits(settings)?;
    Ok(optional(settings.get("kyorux_plugin_dir")).map(|dir| {
        let value = settings.get("plugins");
        PluginFolder {
            dir: PathBuf::from(dir),
            limits,
            bundled: BUNDLED_PLUGINS.lines().map(str::to_owned).collect(),
            enabled: (!list(value).eq(["bundled"]))
                .then(|| enabled(value, BUNDLED_PLUGINS.lines())),
        }
    }))
}

fn read_folder(folder: Option<&PluginFolder>) -> Result<Arc<PluginSet>, String> {
    match folder {
        Some(folder) => folder.read().map_err(|errors| errors.join("\n")),
        None => Ok(Arc::default()),
    }
}

fn enabled<'a>(value: &str, bundled: impl IntoIterator<Item = &'a str>) -> BTreeSet<String> {
    let mut names = list(value).peekable();
    if names.peek() == Some(&"off") {
        return BTreeSet::new();
    }
    let mut enabled: BTreeSet<_> = names
        .filter(|name| *name != "off")
        .map(str::to_owned)
        .collect();
    if enabled.remove("bundled") {
        enabled.extend(bundled.into_iter().map(str::to_owned));
    }
    enabled
}

fn port_maps(settings: &Settings) -> Result<HashMap<u16, u16>, String> {
    settings
        .list("port_maps")
        .into_iter()
        .map(|mapping| {
            let invalid = || format!("invalid port mapping (`port_maps`): {mapping}");
            let (host, listen) = mapping.split_once(':').ok_or_else(invalid)?;
            let port = |part: &str| {
                part.trim()
                    .parse::<std::num::NonZeroU16>()
                    .map(|n| n.get())
                    .map_err(|_| invalid())
            };
            Ok((port(listen)?, port(host)?))
        })
        .collect()
}

fn keepalive(settings: &Settings) -> Keepalive {
    if !settings.node_mode {
        return Keepalive::default();
    }
    let pool = settings
        .number("upstream_keepalive_pool_size")
        .and_then(to_usize);
    let pool_size = if pool == Some(0) {
        0
    } else {
        settings
            .number("kyorux_upstream_keepalive_max_idle")
            .and_then(to_usize)
            .or_else(|| {
                settings
                    .has("upstream_keepalive_pool_size")
                    .then_some(pool)
                    .flatten()
            })
            .unwrap_or_else(|| {
                let connections = match settings.get("nginx_events_worker_connections") {
                    "auto" => std::fs::read_to_string("/proc/self/limits")
                        .ok()
                        .and_then(|limits| {
                            limits.lines().find_map(|line| {
                                let soft = line
                                    .strip_prefix("Max open files")?
                                    .split_whitespace()
                                    .next()?;
                                if soft == "unlimited" {
                                    Some(16_384)
                                } else {
                                    soft.parse::<usize>().ok()
                                }
                            })
                        })
                        .unwrap_or(1024)
                        .clamp(1024, 16_384),
                    _ => settings
                        .number("nginx_events_worker_connections")
                        .and_then(to_usize)
                        .unwrap_or(512),
                };
                (connections / 2).clamp(1, 4096)
            })
    };
    Keepalive {
        pool_size,
        idle_timeout: duration(settings, "upstream_keepalive_idle_timeout")
            .filter(|d| !d.is_zero()),
    }
}

fn workers(settings: &mut Settings) -> usize {
    let key = "nginx_main_worker_processes";
    if settings.get(key) == "NONE" {
        return 1;
    }
    if let Some(count) = settings.number(key).and_then(to_usize).filter(|&n| n > 0) {
        return count;
    }
    if settings.get(key) != "auto" {
        settings.warn(key);
    }
    std::thread::available_parallelism().map_or(1, usize::from)
}

fn to_usize(number: f64) -> Option<usize> {
    (number >= 0.0 && number < usize::MAX as f64).then_some(number as usize)
}

fn to_u32(number: f64) -> Option<u32> {
    (number >= 0.0 && number <= f64::from(i32::MAX)).then_some(number as u32)
}

fn duration(settings: &Settings, key: &str) -> Option<Duration> {
    Duration::try_from_secs_f64(settings.number(key)?).ok()
}

fn identities(
    settings: &Settings,
    property: &str,
    tls: bool,
    prefix: &Path,
) -> Result<Vec<TlsIdentity>, String> {
    if !tls {
        return Ok(vec![]);
    }
    let cert_name = format!("{property}_cert");
    let key_name = format!("{property}_cert_key");
    let certs = settings.list(&cert_name);
    let keys = settings.list(&key_name);
    match (certs.len(), keys.len()) {
        (0, 0) => {
            let stem = match property {
                "ssl" => "kong-default".to_owned(),
                _ => format!(
                    "{}-kong-default",
                    property.trim_end_matches("_ssl").replace('_', "-")
                ),
            };
            Ok([stem.clone(), format!("{stem}-ecdsa")]
                .iter()
                .filter_map(|stem| default_identity(prefix, stem))
                .collect())
        }
        (0, _) => Err(format!("{cert_name} must be specified")),
        (_, 0) => Err(format!("{key_name} must be specified")),
        (n, m) if n != m => Err(format!(
            "{cert_name} was specified {n} times while {key_name} was specified {m} times"
        )),
        _ => Ok(certs
            .into_iter()
            .zip(keys)
            .map(|(cert, key)| TlsIdentity {
                cert: cert.into(),
                key: key.into(),
            })
            .collect()),
    }
}

fn identity(settings: &Settings, property: &str) -> Result<Option<TlsIdentity>, String> {
    let cert = format!("{property}_cert");
    let key = format!("{property}_cert_key");
    match (optional(settings.get(&cert)), optional(settings.get(&key))) {
        (Some(cert), Some(key)) => Ok(Some(TlsIdentity {
            cert: cert.into(),
            key: key.into(),
        })),
        (Some(_), None) => Err(format!("{key} must be specified")),
        (None, Some(_)) => Err(format!("{cert} must be specified")),
        (None, None) => Ok(None),
    }
}

fn default_identity(prefix: &Path, stem: &str) -> Option<TlsIdentity> {
    let ssl = prefix.join("ssl");
    let cert = ssl.join(format!("{stem}.crt"));
    let key = ssl.join(format!("{stem}.key"));
    (cert.is_file() && key.is_file()).then_some(TlsIdentity { cert, key })
}

fn cluster(
    settings: &mut Settings,
    proxy: &[Listener],
    admin: &[Listener],
    pdk_trust: Option<&ClientTrust>,
) -> Result<Option<ClusterOptions>, String> {
    let outbound_proxy = cluster_proxy(settings, pdk_trust)?;
    let role = settings.get("role");
    let mode = settings.get("cluster_mtls");
    let pki = matches!(mode, "pki" | "pki_check_cn");
    let common_names = settings.list("cluster_allowed_common_names");
    let allow_any_name = boolean(settings.get("kyorux_cluster_allow_any_common_name"));
    if !(role == "control_plane" && pki) && !common_names.is_empty() {
        return Err("cluster_allowed_common_names requires a PKI control plane".into());
    }
    if allow_any_name && (role != "control_plane" || mode != "pki" || !common_names.is_empty()) {
        return Err("kyorux_cluster_allow_any_common_name requires a pki control plane without cluster_allowed_common_names".into());
    }
    if role == "traditional" {
        for key in [
            "cluster_cert",
            "cluster_cert_key",
            "cluster_ca_cert",
            "cluster_mtls",
            "cluster_server_name",
            "cluster_control_plane",
        ] {
            if settings.has(key) {
                settings.warn(key);
            }
        }
        return Ok(None);
    }
    for key in [
        "cluster_rpc",
        "cluster_incremental_sync",
        "cluster_ocsp",
        "cluster_cjson",
    ] {
        if !matches!(settings.get(key), "off" | "false") {
            return Err(format!("{key} is unsupported in hybrid v1"));
        }
    }
    let max_payload = settings
        .number("cluster_max_payload")
        .and_then(to_usize)
        .ok_or("cluster_max_payload outside supported range")?;
    let pair = identity(settings, "cluster")
        .ok()
        .flatten()
        .ok_or("cluster certificate and key must be provided to use Hybrid mode")?;
    pair.validate("cluster")
        .map_err(|error| error.to_string())?;
    let ca = optional(settings.get("cluster_ca_cert"))
        .map(|value| {
            load_ca(Path::new(value))
                .map_err(|_| "cluster_ca_cert: failed loading certificate".to_owned())
        })
        .transpose()?;
    if role == "control_plane" {
        if admin.is_empty() {
            return Err("admin_listen must be specified when role = \"control_plane\"".into());
        }
        if settings
            .get("cluster_listen")
            .split(',')
            .next()
            .is_none_or(|s| matches!(s.trim(), "" | "off"))
        {
            return Err("cluster_listen must be specified when role = \"control_plane\"".into());
        }
        if settings.get("database") == "off" {
            return Err("in-memory storage can not be used when role = \"control_plane\"".into());
        }
        if pki && ca.is_none() {
            return Err("cluster_ca_cert must be specified in PKI mode".into());
        }
        let allowed_common_names = if pki && !allow_any_name {
            if common_names.is_empty()
                || common_names
                    .iter()
                    .any(|name| name.is_empty() || name.chars().any(char::is_control))
            {
                return Err("cluster_allowed_common_names must contain a comma-separated list of certificate common names".into());
            }
            Some(common_names.into_iter().map(str::to_owned).collect())
        } else {
            None
        };
        let (listeners, partial) =
            listeners::parse_listeners("cluster_listen", settings.get("cluster_listen"))?;
        if partial
            || listeners
                .iter()
                .any(|listener| listener.http2 || listener.proxy_protocol)
        {
            return Err("cluster_listen: unsupported listener flags for WebSocket v1".into());
        }
        let purge_delay = settings
            .number("cluster_data_plane_purge_delay")
            .filter(|n| *n <= i32::MAX as f64)
            .ok_or("cluster_data_plane_purge_delay outside supported range")?;
        return Ok(Some(ClusterOptions::ControlPlane(ControlPlaneOptions {
            listeners,
            identity: pair,
            max_payload,
            purge_delay,
            client_ca: if pki { ca } else { None },
            allowed_common_names,
        })));
    }
    if proxy.is_empty() {
        return Err("proxy_listen must be specified when role = \"data_plane\"".into());
    }
    if settings.get("database") != "off" {
        return Err("only in-memory storage can be used when role = \"data_plane\"\nHint: set database = off in your kong.conf".into());
    }
    let trust = if pki {
        let roots = match ca {
            Some(roots) => roots,
            None => ClientTrust::resolve(pdk_trust)?.roots.clone(),
        };
        ClusterTrust::Pki {
            roots,
            server_name: optional(settings.get("cluster_server_name")).map(str::to_owned),
        }
    } else {
        if ca.is_some() {
            settings.warn("cluster_ca_cert");
        }
        if !settings.get("cluster_server_name").is_empty() {
            settings.warn("cluster_server_name");
        }
        ClusterTrust::Shared
    };
    let address = settings.get("cluster_control_plane").to_owned();
    Ok(Some(ClusterOptions::DataPlane(DataPlaneOptions {
        address,
        cert: pair.cert,
        key: pair.key,
        trust,
        max_payload,
        labels: cluster_labels(settings.list("cluster_dp_labels"))?,
        proxy: outbound_proxy,
    })))
}

fn cluster_proxy(
    settings: &mut Settings,
    pdk_trust: Option<&ClientTrust>,
) -> Result<Option<ClusterProxy>, String> {
    let proxy_server = optional(settings.get("proxy_server"))
        .map(ClusterProxy::parse)
        .transpose()?;
    let use_proxy = boolean(settings.get("cluster_use_proxy"));
    let outbound_proxy = if settings.get("role") == "data_plane" && use_proxy {
        let mut proxy = proxy_server
            .ok_or("cluster_use_proxy is turned on but no proxy_server is configured")?;
        proxy
            .configure_tls(boolean(settings.get("proxy_server_ssl_verify")), pdk_trust)
            .map_err(|error| format!("proxy_server: {error}"))?;
        Some(proxy)
    } else {
        None
    };
    if outbound_proxy
        .as_ref()
        .is_none_or(|proxy| !proxy.is_https())
        && settings.has("proxy_server_ssl_verify")
    {
        settings.warn("proxy_server_ssl_verify");
    }
    if outbound_proxy.is_none() && settings.has("proxy_server") {
        settings.warn("proxy_server");
    }
    if settings.get("role") == "traditional" && use_proxy {
        if optional(settings.get("proxy_server")).is_none() {
            return Err("cluster_use_proxy is turned on but no proxy_server is configured".into());
        }
        settings.warn("cluster_use_proxy");
    }
    Ok(outbound_proxy)
}

fn cluster_labels(labels: Vec<&str>) -> Result<BTreeMap<String, String>, String> {
    if labels.len() > 10 {
        return Err("cluster_dp_labels: count exceeded 10 max elements".into());
    }
    let valid = |s: &str| {
        s.len() <= 63
            && s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
            && s.as_bytes().last().is_some_and(u8::is_ascii_alphanumeric)
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
    };
    let mut result = BTreeMap::new();
    for label in labels {
        let (key, value) = label.split_once(':').unwrap_or_default();
        if !valid(key)
            || ["kong", "konnect", "insomnia", "mesh", "kic"]
                .iter()
                .any(|prefix| key.to_ascii_lowercase().starts_with(prefix))
        {
            return Err("cluster_dp_labels: label key validation failed".into());
        }
        if !valid(value) {
            return Err("cluster_dp_labels: label value validation failed".into());
        }
        result.insert(key.to_owned(), value.to_owned());
    }
    Ok(result)
}

fn real_ip(settings: &mut Settings) -> Result<RealIp, String> {
    let mut trusted = Vec::new();
    let mut unix = false;
    for value in settings.list("trusted_ips") {
        if value == "unix:" {
            unix = true;
            continue;
        }
        trusted.push(value.parse().map_err(|()| format!(
            "trusted_ips must be a comma separated list in the form of IPv4 or IPv6 address or CIDR block or 'unix:', got '{value}'"
        ))?);
    }
    if unix {
        settings.warn("trusted_ips");
    }
    let name = match settings.get("nginx_proxy_real_ip_header") {
        "NONE" => "X-Real-IP",
        value => value,
    };
    let proxy_protocol = name == "proxy_protocol";
    let header = optional(name).and_then(|value| {
        (value != "proxy_protocol")
            .then(|| value.parse().ok())
            .flatten()
    });
    if header.is_none() && !proxy_protocol {
        settings.warn("nginx_proxy_real_ip_header");
    }
    Ok(RealIp {
        trusted,
        header,
        proxy_protocol,
        recursive: settings.get("nginx_proxy_real_ip_recursive") == "on",
    })
}

fn dns(settings: &mut Settings) -> Result<Option<DnsOptions>, String> {
    let modern = boolean(settings.get("new_dns_client"));
    for (key, host) in [
        ("dns_resolver", "dns_hostsfile"),
        ("resolver_address", "resolver_hosts_file"),
    ] {
        for value in settings.list(key) {
            if listeners::resolver_address(value).is_none() {
                return Err(format!(
                    "{key} must be a comma separated list in the form of IPv4/6 or IPv4/6:port, got '{value}'"
                ));
            }
        }
        let path = settings.get(host);
        if !path.is_empty() && !Path::new(path).is_file() {
            return Err(format!("{host}: file does not exist"));
        }
    }
    let mut order = Vec::new();
    for (key, active) in [("dns_order", !modern), ("resolver_family", modern)] {
        for token in settings.list(key) {
            let record = match token.to_ascii_uppercase().as_str() {
                "A" => DnsRecord::A,
                "AAAA" => DnsRecord::Aaaa,
                "SRV" => DnsRecord::Srv,
                "LAST" if key == "dns_order" => DnsRecord::Last,
                "CNAME" if key == "dns_order" => DnsRecord::Cname,
                _ => return Err(format!("{key}: invalid entry '{token}'")),
            };
            if active {
                order.push(record);
            }
        }
    }
    let [resolver, hosts, valid, stale, not_found, error, capacity] = if modern {
        [
            "resolver_address",
            "resolver_hosts_file",
            "resolver_valid_ttl",
            "resolver_stale_ttl",
            "resolver_error_ttl",
            "resolver_error_ttl",
            "resolver_lru_cache_size",
        ]
    } else {
        [
            "dns_resolver",
            "dns_hostsfile",
            "dns_valid_ttl",
            "dns_stale_ttl",
            "dns_not_found_ttl",
            "dns_error_ttl",
            "dns_cache_size",
        ]
    };
    Ok(Some(DnsOptions {
        servers: settings
            .list(resolver)
            .into_iter()
            .filter_map(listeners::resolver_address)
            .collect(),
        hosts: optional(settings.get(hosts)).unwrap_or("/etc/hosts").into(),
        order,
        valid: duration(settings, valid),
        stale: duration(settings, stale).unwrap_or_default(),
        not_found: duration(settings, not_found).unwrap_or(Duration::from_secs(30)),
        error: duration(settings, error).unwrap_or(Duration::from_secs(1)),
        capacity: settings
            .number(capacity)
            .and_then(to_usize)
            .unwrap_or(10_000),
    }))
}

/// Fuzzing entry point: file parsing, default merging, aliasing and validation
/// of kong.conf text, without reading the process environment.
#[cfg(fuzzing)]
pub fn fuzz_kong_conf(input: &str) {
    let settings = Settings::merge(input, true, false, []);
    let _ = resolve_settings(
        settings,
        NodeArgs::default(),
        None,
        true,
        &mut Redactions::default(),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_settings_are_scoped_to_the_hybrid_client() {
        let resolve = |file| {
            resolve_settings(
                Settings::merge(file, true, false, []),
                NodeArgs::default(),
                None,
                true,
                &mut Redactions::default(),
            )
        };
        let node = resolve("database = off\nproxy_server = http://user:secret@localhost").unwrap();
        assert!(node.unsupported.iter().any(|key| key == "proxy_server"));
        for file in [
            "database = off\ncluster_use_proxy = on",
            "database = off\nproxy_server = http://user:secret@localhost?query",
            "database = off\nproxy_server_ssl_verify = invalid",
        ] {
            let error = resolve(file).err().unwrap();
            assert!(
                error.contains("proxy_server") && !error.contains("secret"),
                "{error}"
            );
        }
    }

    #[test]
    fn resolves_pre_auth_body_limit_in_bytes() {
        let resolve = |file| {
            let settings = Settings::merge(file, true, false, []);
            resolve_settings(
                settings,
                NodeArgs::default(),
                None,
                true,
                &mut Redactions::default(),
            )
        };
        assert_eq!(
            resolve("database = off")
                .unwrap()
                .options
                .pre_auth_body_limit,
            Some(1024 * 1024)
        );
        assert_eq!(
            resolve("database = off\nkyorux_pre_auth_body_limit = 65536")
                .unwrap()
                .options
                .pre_auth_body_limit,
            Some(65536)
        );
        let error = resolve("database = off\nkyorux_pre_auth_body_limit = 0")
            .err()
            .unwrap();
        assert!(error.contains("kyorux_pre_auth_body_limit"));
    }

    #[test]
    fn resolves_http2_per_proxy_listener_with_cli_env_and_file_precedence() {
        let resolve = |file, env: Option<&str>, args| {
            let settings = Settings::merge(
                file,
                true,
                false,
                env.map(|value| ("KONG_PROXY_LISTEN".into(), value.into())),
            );
            let node =
                resolve_settings(settings, args, None, true, &mut Redactions::default()).unwrap();
            assert!(!node.unsupported.iter().any(|key| key == "proxy_listen"));
            node.options
                .proxy
                .into_iter()
                .map(|listener| (listener.address, listener.tls, listener.http2))
                .collect::<Vec<_>>()
        };
        let entry = |address: &str, tls, http2| (address.to_owned(), tls, http2);
        assert_eq!(
            resolve("database = off", None, NodeArgs::default()),
            [
                entry("0.0.0.0:8000", false, false),
                entry("0.0.0.0:8443", true, true),
            ]
        );
        let file = "database = off\nproxy_listen = 127.0.0.1:8000 http2, 127.0.0.1:8443 ssl";
        assert_eq!(
            resolve(file, None, NodeArgs::default()),
            [
                entry("127.0.0.1:8000", false, true),
                entry("127.0.0.1:8443", true, false),
            ]
        );
        let env = Some("127.0.0.1:8000, 127.0.0.1:8443 ssl http2");
        assert_eq!(
            resolve(file, env, NodeArgs::default()),
            [
                entry("127.0.0.1:8000", false, false),
                entry("127.0.0.1:8443", true, true),
            ]
        );
        assert_eq!(
            resolve(
                file,
                env,
                NodeArgs {
                    listen: Some("off".into()),
                    ..NodeArgs::default()
                }
            ),
            [entry("127.0.0.1:8443", true, true)]
        );
        assert_eq!(
            resolve(
                file,
                env,
                NodeArgs {
                    listen: Some("127.0.0.1:9000 http2".into()),
                    listen_ssl: Some("off".into()),
                    ..NodeArgs::default()
                }
            ),
            [entry("127.0.0.1:9000", false, true)]
        );
    }

    #[test]
    fn resolves_client_ssl_identity_only_when_enabled() {
        let file = "database = off\nclient_ssl = on\nclient_ssl_cert = client.pem\nclient_ssl_cert_key = client.key";
        let resolve = |env| {
            let settings = Settings::merge(file, true, false, env);
            resolve_settings(
                settings,
                NodeArgs::default(),
                None,
                true,
                &mut Redactions::default(),
            )
            .unwrap()
        };

        let enabled = resolve(Some(("KONG_CLIENT_SSL_CERT".into(), "env.pem".into())));
        assert!(enabled.options.client_ssl_enabled);
        let identity = enabled.options.client_ssl.unwrap();
        assert_eq!(identity.cert, Path::new("env.pem"));
        assert_eq!(identity.key, Path::new("client.key"));
        assert!(enabled.unsupported.is_empty());

        let disabled = resolve(Some(("KONG_CLIENT_SSL".into(), "off".into())));
        assert!(!disabled.options.client_ssl_enabled);
        assert!(disabled.options.client_ssl.is_none());
        assert!(disabled.unsupported.is_empty());
    }

    #[test]
    fn resolves_runtime_settings_from_node_configuration() {
        let config = r#"
database = off
proxy_listen = 127.0.0.1:8000 http2 reuseport backlog=1024, [::1]:8443 ssl
admin_listen = off
status_listen = off
nginx_worker_processes = 4
nginx_events_worker_connections = 2048
upstream_keepalive_idle_timeout = 4.5
dns_resolver = 127.0.0.2, [::1]:5353
dns_order = AAAA, A
dns_valid_ttl = 42
router_flavor = traditional
plugins = bundled, external-plugin
vaults = off
port_maps = 443:8443
"#;
        let settings = Settings::merge(config, true, false, []);
        let node = resolve_settings(
            settings,
            NodeArgs::default(),
            None,
            true,
            &mut Redactions::default(),
        )
        .unwrap();
        let options = node.options;
        assert_eq!(options.threads, 4);
        assert_eq!(options.router_flavor, RouterFlavor::Traditional);
        assert!(options.proxy[0].http2 && options.proxy[0].reuseport);
        assert_eq!(options.proxy[0].backlog, Some(1024));
        assert!(options.proxy[1].tls);
        assert_eq!(options.port_maps[&8443], 443);
        assert_eq!(options.keepalive.pool_size, 1024);
        assert_eq!(
            options.keepalive.idle_timeout,
            Some(Duration::from_millis(4500))
        );
        let dns = options.dns.unwrap();
        assert_eq!(
            dns.servers,
            [
                "127.0.0.2:53".parse().unwrap(),
                "[::1]:5353".parse().unwrap()
            ]
        );
        assert!(matches!(
            dns.order.as_slice(),
            [DnsRecord::Aaaa, DnsRecord::A]
        ));
        assert_eq!(dns.valid, Some(Duration::from_secs(42)));
        assert!(!options.revision.pdk.env_vault);
        let names = options.revision.plugins.as_ref().unwrap();
        assert!(names.contains("kyorux-oidc") && names.contains("external-plugin"));
        assert!(
            node.unsupported
                .contains(&"nginx_events_worker_connections".to_owned())
        );
    }
}

#[cfg(test)]
mod property_tests {
    use super::*;
    use proptest::prelude::*;

    const PROPERTIES: &[&str] = &[
        "router_flavor",
        "proxy_listen",
        "stream_listen",
        "admin_listen",
        "dns_resolver",
        "dns_order",
        "port_maps",
        "headers",
        "nginx_worker_processes",
        "upstream_keepalive_idle_timeout",
        "tracing_sampling_rate",
        "trusted_ips",
        "untrusted_lua_sandbox_environment",
        "kyorux_admin_auth",
        "pg_port",
    ];

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(128))]

        #[test]
        fn prop_kong_file_and_environment(
            input in ".{0,384}",
            key in prop::sample::select(PROPERTIES),
            value in prop_oneof![
                ".{0,60}",
                prop::sample::select(vec![
                    "", "off", "auto", "1e300", "0x100", "3.5", "127.0.0.1:8000 http2",
                    "[::1]:8000 ssl", "80:8000, 443:8443", "traditional", "expressions",
                ]).prop_map(str::to_owned),
            ],
            extras in prop::collection::vec(("[A-Za-z_]{0,20}", ".{0,32}"), 0..5),
        ) {
            let file = format!("database = off\n{key} = {value}\n{input}");
            let env_name = format!("KONG_{}", key.to_ascii_uppercase());
            let mut env: Vec<_> = extras.into_iter()
                .map(|(suffix, raw)| (format!("KONG_{suffix}"), raw))
                .collect();
            env.push((env_name, value.clone()));
            for (file, env) in [(file.as_str(), Vec::new()), ("database = off", env)] {
                let settings = Settings::merge(file, true, false, env);
                if file == "database = off" {
                    prop_assert_eq!(settings.get(key), value.trim());
                }
                if let Err(error) = resolve_settings(
                    settings, NodeArgs::default(), None, true, &mut Redactions::default()
                ) {
                    prop_assert!(!error.is_empty());
                }
            }
        }
    }
}
