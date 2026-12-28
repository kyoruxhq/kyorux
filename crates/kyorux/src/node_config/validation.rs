use std::str::FromStr;
use std::time::Duration;

use super::listeners;
use super::parse::{Settings, boolean, validate_enum};

pub(super) fn validate(settings: &Settings) -> Result<(), String> {
    for (key, variants) in [
        ("database", &["postgres", "cassandra", "off"][..]),
        ("role", &["data_plane", "control_plane", "traditional"]),
        (
            "router_flavor",
            &["traditional", "traditional_compatible", "expressions"],
        ),
        ("kyorux_plugin_defaults", &["kyorux", "kong"]),
        ("cluster_mtls", &["shared", "pki", "pki_check_cn"]),
        (
            "log_level",
            &[
                "debug", "info", "notice", "warn", "error", "crit", "alert", "emerg",
            ],
        ),
        ("cluster_ocsp", &["on", "off", "optional"]),
        ("worker_consistency", &["strict", "eventual"]),
        ("untrusted_lua", &["on", "off", "sandbox"]),
        (
            "error_default_type",
            &[
                "application/json",
                "application/xml",
                "text/html",
                "text/plain",
            ],
        ),
        ("kyorux_credential_encryption_mode", &["encrypt", "hash"]),
        ("kyorux_admin_exposure", &["warn", "error"]),
    ] {
        validate_enum(key, settings.get(key), variants)?;
    }
    // A typo in the authentication switch must not expose an unauthenticated listener.
    for key in [
        "kyorux_admin_auth",
        "kyorux_cluster_allow_any_common_name",
        "kyorux_admin_audit_reads",
        "kyorux_access_log_query",
        "kyorux_credential_encryption",
        "kyorux_credential_encryption_legacy_lookup",
        "cluster_use_proxy",
        "proxy_server_ssl_verify",
    ] {
        if !matches!(settings.get(key), "on" | "off" | "true" | "false") {
            return Err(format!("{key} must be on, off, true or false"));
        }
    }
    if settings.has("router_consistency") {
        validate_enum(
            "router_consistency",
            settings.get("router_consistency"),
            &["strict", "eventual"],
        )?;
    }
    if settings.get("database") == "cassandra" {
        return Err("Cassandra as a datastore for Kong is not supported in versions 3.4 and above. Please use Postgres.".into());
    }
    let cipher = settings.get("ssl_cipher_suite");
    if !matches!(
        cipher,
        "modern" | "intermediate" | "old" | "fips" | "custom"
    ) {
        return Err(format!("Undefined cipher suite {cipher}"));
    }
    for (key, min, message) in [
        ("upstream_keepalive_pool_size", 0.0, "0 or greater"),
        ("upstream_keepalive_max_requests", 0.0, "0 or greater"),
        ("upstream_keepalive_idle_timeout", 0.0, "0 or greater"),
        ("cluster_data_plane_purge_delay", 60.0, "60 or greater"),
        (
            "cluster_max_payload",
            4_194_304.0,
            "4194304 (4MB) or greater",
        ),
    ] {
        if settings.number(key).is_none_or(|n| n < min) {
            return Err(format!("{key} must be {message}"));
        }
    }
    if settings.get("kyorux_upstream_keepalive_max_idle") != "auto"
        && settings
            .number("kyorux_upstream_keepalive_max_idle")
            .is_none_or(|n| n < 1.0 || n.fract() != 0.0)
    {
        return Err(
            "kyorux_upstream_keepalive_max_idle must be 'auto' or a positive integer".into(),
        );
    }
    for key in [
        "lua_max_req_headers",
        "lua_max_resp_headers",
        "lua_max_uri_args",
        "lua_max_post_args",
    ] {
        if settings
            .number(key)
            .is_none_or(|n| !(1.0..=1000.0).contains(&n) || n.fract() != 0.0)
        {
            return Err(format!("{key} must be an integer between 1 and 1000"));
        }
    }
    if settings
        .number("worker_state_update_frequency")
        .is_none_or(|n| n <= 0.0)
    {
        return Err("worker_state_update_frequency must be greater than 0".into());
    }
    if settings
        .number("kyorux_readiness_pg_timeout")
        .is_none_or(|n| !(0.0..=2147483647.0).contains(&n) || n.fract() != 0.0)
    {
        return Err("kyorux_readiness_pg_timeout must be an integer from 0 to 2147483647".into());
    }
    for key in ["pg", "pg_ro"] {
        for name in [
            "max_concurrent_queries",
            "semaphore_timeout",
            "keepalive_timeout",
            "pool_size",
            "backlog",
        ] {
            let name = format!("{key}_{name}");
            let value = settings.get(&name);
            if value.starts_with("{vault://") {
                continue;
            }
            if !value.is_empty() {
                let n = settings
                    .number(&name)
                    .ok_or_else(|| format!("{name} is not a number: '{value}'"))?;
                if n < 0.0 {
                    return Err(format!("{name} must be greater than 0"));
                }
                if n.fract() != 0.0 {
                    return Err(format!("{name} must be an integer greater than 0"));
                }
            }
        }
        let cert = format!("{key}_ssl_cert");
        let pkey = format!("{key}_ssl_cert_key");
        if settings.get(&cert).is_empty() != settings.get(&pkey).is_empty() {
            return Err(format!("{cert} and {pkey} must be set together"));
        }
        for name in [cert, pkey] {
            let path = settings.get(&name);
            if !path.is_empty()
                && !path.starts_with("{vault://")
                && !std::path::Path::new(path).exists()
            {
                return Err(format!("{name}: no such file at {path}"));
            }
        }
    }
    let path = settings.get("admin_gui_path");
    if !path.is_empty() && !path.starts_with("{vault://") {
        if !path.starts_with('/') {
            return Err("admin_gui_path must start with a slash ('/')".into());
        }
        if path.len() > 2 && path.ends_with('/') {
            return Err("admin_gui_path must not end with a slash ('/')".into());
        }
        if !path
            .bytes()
            .all(|ch| ch.is_ascii_alphanumeric() || b"-_/".contains(&ch))
        {
            return Err("admin_gui_path can only contain letters, digits, hyphens ('-'), underscores ('_'), and slashes ('/')".into());
        }
        if path.contains("//") {
            return Err("admin_gui_path must not contain continuous slashes ('/')".into());
        }
    }
    let labels = settings.list("cluster_dp_labels");
    match settings.get("role") {
        "control_plane" if boolean(settings.get("cluster_use_proxy")) => {
            return Err("cluster_use_proxy can not be used when role = \"control_plane\"".into());
        }
        "control_plane" if !labels.is_empty() => {
            return Err("cluster_dp_labels can not be used when role = \"control_plane\"".into());
        }
        "data_plane"
            if boolean(settings.get("cluster_use_proxy"))
                && settings.get("proxy_server").is_empty() =>
        {
            return Err("cluster_use_proxy is turned on but no proxy_server is configured".into());
        }
        "traditional" if !labels.is_empty() => {
            return Err("cluster_dp_labels can only be used when role = \"data_plane\"".into());
        }
        _ => {}
    }
    if boolean(settings.get("wasm")) {
        return Err("wasm is not supported by this build (Kyorux API Gateway ships without WasmX); set 'wasm = off'".into());
    }
    for key in ["admin_gui_listen", "cluster_listen"] {
        listeners::parse_listeners(key, settings.get(key))?;
    }
    Ok(())
}

pub(super) fn plugin_limits(settings: &Settings) -> Result<kyorux_proxy::PluginLimits, String> {
    fn positive<T: FromStr + Default + PartialEq>(
        settings: &Settings,
        key: &str,
    ) -> Result<T, String> {
        settings
            .get(key)
            .parse::<T>()
            .ok()
            .filter(|value| *value != T::default())
            .ok_or_else(|| format!("{key} must be a positive integer"))
    }
    Ok(kyorux_proxy::PluginLimits {
        memory: positive(settings, "kyorux_plugin_memory")?,
        cpu: Duration::from_millis(positive(settings, "kyorux_plugin_cpu_ms")?),
        instances: positive(settings, "kyorux_plugin_instances")?,
    })
}
