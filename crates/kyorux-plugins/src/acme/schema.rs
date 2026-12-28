use std::time::Duration;

use kyorux_config::valid_plugin_host;
use kyorux_pdk::ConfigError;
use kyorux_pdk::schema::{ConfigReader, ERR_REQUIRED};
use serde_json::Value;

use crate::redis_pool::{self, RedisConfig};

const DEFAULT_API: &str = "https://acme-v02.api.letsencrypt.org/directory";
const RESERVED: [&str; 3] = [super::RENEW, super::LAST_RUN, super::CERT];

pub(super) struct Settings {
    pub email: String,
    pub api: String,
    pub eab_kid: Option<String>,
    pub eab_key: Option<String>,
    pub rsa_bits: Option<u32>,
    pub domains: Vec<String>,
    pub any_domain: bool,
    pub max_dynamic_orders_per_hour: i64,
    pub require_dynamic_route: bool,
    pub ipv4: bool,
    pub threshold: f64,
    pub backoff: f64,
    pub chain: Option<String>,
    pub account_key: Option<AccountKey>,
}

pub(super) struct AccountKey {
    pub kid: String,
    pub set: Option<String>,
}

pub(super) enum Backend {
    Shm(String),
    Redis(RedisConfig, String, f64),
    Consul(HttpBackend),
    Vault(HttpBackend, VaultOptions),
}

pub(super) struct HttpBackend {
    pub base: String,
    pub prefix: String,
    pub timeout: Duration,
    pub token: Option<String>,
    pub verify: bool,
}

pub(super) struct VaultOptions {
    pub server_name: Option<String>,
    pub kubernetes: bool,
    pub auth_path: String,
    pub auth_role: Option<String>,
    pub jwt_path: String,
}

pub(super) fn parse(config: &Value) -> Result<(Settings, Backend), Vec<ConfigError>> {
    let mut r = ConfigReader::new(config);
    let account_email = r.value("account_email");
    let email = r.referenceable("account_email").unwrap_or_default();
    if account_email.is_none_or(Value::is_null) {
        r.error("account_email", ERR_REQUIRED);
    } else if account_email.is_some_and(Value::is_string) && email.is_empty() {
        r.error("account_email", "length must be at least 1");
    } else if !email.is_empty() && !email.contains('@') {
        // The unanchored Lua pattern can match a single @.
        r.error("account_email", format!("invalid value: {email}"));
    }

    let api = r.string("api_uri", DEFAULT_API);
    let tos = r.bool("tos_accepted", Some(false)).unwrap_or_default();
    let api_url = url::Url::parse(&api).ok();
    if api.is_empty() {
        r.error("api_uri", "length must be at least 1");
    } else if api.starts_with("//") {
        r.error("api_uri", "missing scheme in url");
    } else if !api.contains("://") || api_url.as_ref().and_then(url::Url::host).is_none() {
        r.error("api_uri", "missing host in url");
    } else if !matches!(
        api_url.as_ref().map(url::Url::scheme),
        Some("http" | "https")
    ) {
        r.error("api_uri", "unsupported ACME URL scheme");
    }
    if !tos
        && matches!(
            api.as_str(),
            "https://acme-v02.api.letsencrypt.org" | "https://acme-staging-v02.api.letsencrypt.org"
        )
    {
        r.error("tos_accepted", "value must be true");
        r.error(
            "@entity",
            "terms of service must be accepted, see https://letsencrypt.org/repository/",
        );
    }
    let cert_type = r.string("cert_type", "rsa");
    if !matches!(cert_type.as_str(), "rsa" | "ecc") {
        r.error("cert_type", "expected one of: rsa, ecc");
    }
    let bits = r.opt_number("rsa_key_size").unwrap_or(4096.0);
    if !matches!(bits, 2048.0 | 3072.0 | 4096.0) {
        r.error("rsa_key_size", "expected one of: 2048, 3072, 4096");
    }
    let account_key = child(&mut r, "account_key", |key| AccountKey {
        kid: required_string(key, "key_id"),
        set: string(key, "key_set"),
    });
    let domains = if r
        .value("domains")
        .and_then(Value::as_object)
        .is_some_and(serde_json::Map::is_empty)
    {
        Vec::new()
    } else {
        r.string_array("domains", Some(&[]), validate_domain)
    };
    let max_dynamic_orders_per_hour = r
        .opt_number("kyorux_max_dynamic_orders_per_hour")
        .unwrap_or(50.0);
    if !(0.0..=i32::MAX as f64).contains(&max_dynamic_orders_per_hour)
        || max_dynamic_orders_per_hour.fract() != 0.0
    {
        r.error(
            "kyorux_max_dynamic_orders_per_hour",
            "expected a nonnegative integer",
        );
    }
    let settings = Settings {
        email,
        api,
        eab_kid: referenceable(&mut r, "eab_kid"),
        eab_key: referenceable(&mut r, "eab_hmac_key"),
        rsa_bits: (cert_type == "rsa").then_some(bits as u32),
        domains,
        any_domain: r.bool("allow_any_domain", Some(false)).unwrap_or_default(),
        max_dynamic_orders_per_hour: max_dynamic_orders_per_hour as i64,
        require_dynamic_route: r
            .bool("kyorux_require_dynamic_route", Some(true))
            .unwrap_or(true),
        ipv4: r
            .bool("enable_ipv4_common_name", Some(true))
            .unwrap_or(true),
        threshold: r.opt_number("renew_threshold_days").unwrap_or(14.0) * 86400.0,
        backoff: r.opt_number("fail_backoff_minutes").unwrap_or(5.0) * 60.0,
        chain: string(&mut r, "preferred_chain"),
        account_key,
    };
    let storage = r.string("storage", "shm");
    match storage.as_str() {
        "kong" => r.error("@entity", "\"kong\" storage can't be used with dbless mode"),
        "shm" | "redis" | "consul" | "vault" => {}
        _ => r.error(
            "storage",
            "expected one of: kong, shm, redis, consul, vault",
        ),
    }
    let storage_config = r.value("storage_config").unwrap_or(&Value::Null);
    let mut sc = ConfigReader::new(storage_config);
    let shm = child(&mut sc, "shm", |c| {
        let name = c.string("shm_name", "kong");
        // Built-in HTTP dictionaries declared by nginx_kong.lua.
        if !matches!(
            name.as_str(),
            "kong"
                | "kong_locks"
                | "kong_healthchecks"
                | "kong_cluster_events"
                | "kong_rate_limiting_counters"
                | "kong_core_db_cache"
                | "kong_core_db_cache_miss"
                | "kong_db_cache"
                | "kong_db_cache_miss"
                | "kong_secrets"
                | "kong_dns_cache"
        ) {
            c.error("shm_name", "validation failed");
        }
        name
    });
    child(&mut sc, "kong", |_| ());
    let redis = child(&mut sc, "redis", |c| parse_redis(c, storage == "redis"));
    let consul = child(&mut sc, "consul", |c| http_backend(c, 8500, true));
    let vault = child(&mut sc, "vault", |c| {
        let verify = c.bool("tls_verify", Some(true)).unwrap_or(true);
        let auth = c.string("auth_method", "token");
        if !matches!(auth.as_str(), "token" | "kubernetes") {
            c.error("auth_method", "expected one of: token, kubernetes");
        }
        let options = VaultOptions {
            server_name: string(c, "tls_server_name"),
            kubernetes: auth == "kubernetes",
            auth_path: c.string("auth_path", "kubernetes"),
            auth_role: string(c, "auth_role"),
            jwt_path: c.string(
                "jwt_path",
                "/var/run/secrets/kubernetes.io/serviceaccount/token",
            ),
        };
        (http_backend(c, 8200, verify), options)
    });
    if redis.is_none() && storage == "redis" {
        sc.error("redis.host", ERR_REQUIRED);
        sc.error("redis.port", ERR_REQUIRED);
    }
    if (storage == "redis")
        && storage_config
            .pointer("/redis/host")
            .is_none_or(Value::is_null)
    {
        r.error(
            "@entity",
            "failed conditional validation given value of field 'config.storage'",
        );
    }
    append(&mut r, "storage_config", sc);
    r.finish()?;
    let backend = match storage.as_str() {
        "redis" => {
            let (settings, namespace, scan) = redis.expect("validated Redis config");
            Backend::Redis(settings, namespace, scan)
        }
        "consul" => Backend::Consul(consul.unwrap_or_else(|| default_http(8500))),
        "vault" => {
            let (http, options) = vault.unwrap_or_else(|| {
                (
                    default_http(8200),
                    VaultOptions {
                        server_name: None,
                        kubernetes: false,
                        auth_path: "kubernetes".into(),
                        auth_role: None,
                        jwt_path: "/var/run/secrets/kubernetes.io/serviceaccount/token".into(),
                    },
                )
            });
            Backend::Vault(http, options)
        }
        _ => Backend::Shm(shm.unwrap_or_else(|| "kong".into())),
    };
    Ok((settings, backend))
}

fn parse_redis(r: &mut ConfigReader<'_>, required: bool) -> (RedisConfig, String, f64) {
    let mut record = serde_json::Map::new();
    for field in [
        "host",
        "port",
        "timeout",
        "username",
        "password",
        "database",
        "ssl",
        "ssl_verify",
        "server_name",
    ] {
        if let Some(value) = r.value(field) {
            record.insert(field.into(), value.clone());
        }
    }
    for (old, new) in [("auth", "password"), ("ssl_server_name", "server_name")] {
        if let Some(value) = r.value(old).filter(|v| !v.is_null()) {
            if !value.is_string() {
                r.error(old, "expected a string");
            } else if old == "ssl_server_name" && value.as_str() == Some("") {
                r.error(old, "length must be at least 1");
            } else if record.get(new).is_none_or(Value::is_null) {
                record.insert(new.into(), value.clone());
            }
        }
    }
    let legacy_ns = r.opt_string("namespace");
    let legacy_scan = r.opt_number("scan_count");
    if legacy_scan.is_some_and(|n| n.fract() != 0.0) {
        r.error("scan_count", "expected an integer");
    }
    let mut nested = ConfigReader::new(&Value::Null);
    let mut settings = redis_pool::parse(&mut nested, &Value::Object(record), required);
    if let Err(errors) = nested.finish() {
        for error in errors {
            r.error(
                error.path.trim_start_matches("config.redis."),
                error.message,
            );
        }
    }
    // lua-resty-acme uses a fixed timeout regardless of the shared schema.
    settings.timeout = Duration::from_secs(1);
    let (namespace, scan_count) = child(r, "extra_options", |extra| {
        let ns = extra.opt_string("namespace");
        let count = extra.opt_number("scan_count");
        (ns, count)
    })
    .unwrap_or_default();
    let namespace = namespace.or(legacy_ns).unwrap_or_default();
    if let Some(word) = RESERVED.iter().find(|word| namespace.starts_with(**word)) {
        r.error(
            "extra_options.namespace",
            format!("namespace can't be prefixed with reserved word: {word}"),
        );
    }
    (
        settings,
        namespace,
        scan_count.or(legacy_scan).unwrap_or(10.0),
    )
}

fn default_http(port: u16) -> HttpBackend {
    http_backend(&mut ConfigReader::new(&Value::Null), port, true)
}

fn http_backend(r: &mut ConfigReader<'_>, port: u16, verify: bool) -> HttpBackend {
    let https = r.bool("https", Some(false)).unwrap_or(false);
    let host = r.string("host", "127.0.0.1");
    if !valid_plugin_host(&host) {
        r.error("host", "invalid host name");
    }
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host
    };
    let configured_port = r.opt_number("port").unwrap_or(f64::from(port));
    if configured_port.fract() != 0.0 {
        r.error("port", "expected an integer");
    } else if !(0.0..=65535.0).contains(&configured_port) {
        r.error("port", "expected a value between 0 and 65535");
    }
    let timeout = r.opt_number("timeout").unwrap_or(2000.0);
    HttpBackend {
        base: format!(
            "{}://{host}:{}",
            if https { "https" } else { "http" },
            configured_port as u16
        ),
        prefix: r.string("kv_path", "/acme"),
        timeout: Duration::from_millis(timeout.max(1.0) as u64),
        token: referenceable(r, "token"),
        verify,
    }
}

fn child<T>(
    r: &mut ConfigReader<'_>,
    field: &'static str,
    parse: impl FnOnce(&mut ConfigReader<'_>) -> T,
) -> Option<T> {
    let value = r.value(field).filter(|v| !v.is_null())?;
    let mut sub = ConfigReader::new(value);
    let result = value.is_object().then(|| parse(&mut sub));
    append(r, field, sub);
    result
}

fn append(r: &mut ConfigReader<'_>, field: &str, sub: ConfigReader<'_>) {
    if let Err(errors) = sub.finish() {
        for error in errors {
            let path = error.path.strip_prefix("config").unwrap_or(&error.path);
            r.error(&format!("{field}{path}"), error.message);
        }
    }
}

fn required_string(r: &mut ConfigReader<'_>, field: &'static str) -> String {
    if r.value(field).is_none_or(Value::is_null) {
        r.error(field, ERR_REQUIRED);
    }
    string(r, field).unwrap_or_default()
}

fn string(r: &mut ConfigReader<'_>, field: &'static str) -> Option<String> {
    nonempty(r, field, false)
}

fn referenceable(r: &mut ConfigReader<'_>, field: &'static str) -> Option<String> {
    nonempty(r, field, true)
}

fn nonempty(r: &mut ConfigReader<'_>, field: &'static str, reference: bool) -> Option<String> {
    let value = if reference {
        r.referenceable(field)?
    } else {
        r.opt_string(field)?
    };
    if value.is_empty() {
        r.error(field, "length must be at least 1");
    }
    Some(value)
}

fn validate_domain(value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err("length must be at least 1".into());
    }
    match value.matches('*').count() {
        0 => {}
        1 if value.starts_with("*.") || value.ends_with(".*") => {}
        1 => return Err("invalid wildcard: must be placed at leftmost or rightmost label".into()),
        _ => return Err("invalid wildcard: must have at most one wildcard".into()),
    }
    let host = value.replace('*', "abc");
    if valid_plugin_host(&host)
        || host
            .rsplit_once(':')
            .is_some_and(|(host, port)| valid_plugin_host(host) && port.parse::<u16>().is_ok())
    {
        Ok(())
    } else {
        Err("invalid host name".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn kong_schema_vectors() {
        for (fields, path, message) in [
            (
                json!({"account_email": "notaemail"}),
                "config.account_email",
                "invalid value: notaemail",
            ),
            (
                json!({"api_uri": "https://acme-staging-v02.api.letsencrypt.org"}),
                "config.tos_accepted",
                "value must be true",
            ),
            (
                json!({"api_uri": "https://acme-v02.api.letsencrypt.org"}),
                "config.tos_accepted",
                "value must be true",
            ),
            (
                json!({"storage": "redis", "storage_config": {"redis": {}}}),
                "config.storage_config.redis.host",
                ERR_REQUIRED,
            ),
            (
                json!({"storage": "kong"}),
                "config.@entity",
                "\"kong\" storage can't be used with dbless mode",
            ),
        ] {
            let mut cfg = json!({"account_email": "example@example.com"});
            cfg.as_object_mut()
                .unwrap()
                .extend(fields.as_object().unwrap().clone());
            let errors = parse(&cfg).err().unwrap();
            assert!(
                errors
                    .iter()
                    .any(|e| e.path == path && e.message == message),
                "{errors:?}"
            );
        }
        for fields in [
            json!({"api_uri": "https://api.acme.org"}),
            json!({"api_uri": "https://acme-v02.api.letsencrypt.org", "tos_accepted": true}),
            json!({"account_key": {"key_id": "123", "key_set": "my-key-set"}}),
            json!({"account_key": {"key_id": "123"}}),
            json!({"storage": "redis", "storage_config": {"redis": {"host": "localhost"}}}),
        ] {
            let mut cfg = json!({"account_email": "example@example.com"});
            cfg.as_object_mut()
                .unwrap()
                .extend(fields.as_object().unwrap().clone());
            assert!(parse(&cfg).is_ok(), "{cfg}");
        }
    }
}
