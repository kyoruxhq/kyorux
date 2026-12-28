use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

type Properties = BTreeMap<String, String>;

#[derive(Clone, Default)]
pub(crate) struct Redactions(Vec<String>);

impl Redactions {
    fn add(&mut self, value: &str) {
        let value = value.trim();
        if !value.is_empty() {
            self.0.push(value.to_owned());
            let escaped = value.escape_debug().to_string();
            if escaped != value {
                self.0.push(escaped);
            }
        }
    }

    pub(crate) fn redact<'a>(&self, message: &'a str) -> Cow<'a, str> {
        let mut message = Cow::Borrowed(message);
        for secret in &self.0 {
            if message.contains(secret) {
                message = Cow::Owned(message.replace(secret, "[redacted]"));
            }
        }
        message
    }
}

const DEFAULTS: &str = include_str!("defaults.conf");
const NAMESPACES: &[&str] = &[
    "nginx_main_",
    "nginx_events_",
    "nginx_http_",
    "nginx_upstream_",
    "nginx_proxy_",
    "nginx_location_",
    "nginx_status_",
    "nginx_admin_",
    "nginx_stream_",
    "nginx_supstream_",
    "nginx_sproxy_",
    "nginx_wasm_",
    "pluginserver_",
    "pg_",
    "vault_",
];

const ALIASES: &[(&str, &str)] = &[
    ("nginx_user", "nginx_main_user"),
    ("nginx_daemon", "nginx_main_daemon"),
    ("nginx_worker_processes", "nginx_main_worker_processes"),
    ("real_ip_header", "nginx_proxy_real_ip_header"),
    ("real_ip_recursive", "nginx_proxy_real_ip_recursive"),
    ("opentelemetry_tracing", "tracing_instrumentations"),
    (
        "opentelemetry_tracing_sampling_rate",
        "tracing_sampling_rate",
    ),
    ("router_consistency", "worker_consistency"),
    ("privileged_worker", "dedicated_config_processing"),
];

// Array properties used by the Rust runtime. Vault references are resolved per
// item for these fields, and as a whole value for scalar fields.
const ARRAY_PROPERTIES: &[&str] = &[
    "proxy_listen",
    "stream_listen",
    "cluster_listen",
    "cluster_dp_labels",
    "cluster_allowed_common_names",
    "admin_listen",
    "admin_gui_url",
    "kyorux_admin_allowed_hosts",
    "kyorux_admin_auth_tokens",
    "status_listen",
    "ssl_cert",
    "ssl_cert_key",
    "admin_ssl_cert",
    "admin_ssl_cert_key",
    "status_ssl_cert",
    "status_ssl_cert_key",
    "lua_ssl_trusted_certificate",
    "headers",
    "headers_upstream",
    "port_maps",
    "trusted_ips",
    "dns_resolver",
    "dns_order",
    "resolver_address",
    "resolver_family",
    "plugins",
    "tracing_instrumentations",
    "untrusted_lua_sandbox_requires",
    "untrusted_lua_sandbox_environment",
];

pub fn read_file(input: &str) -> Properties {
    let mut result = Properties::new();
    let mut continued = String::new();
    let mut section = false;
    for line in input.lines().map(str::trim_end) {
        let start = line.trim_start();
        if start.is_empty() || start.starts_with(['#', ';']) {
            continue;
        }
        if let Some(line) = line.strip_suffix('\\') {
            continued.push_str(line);
            continue;
        }
        continued.push_str(line);
        // Penlight leaves quote characters in place. Escaping a hash is the
        // only way to keep it in a file value.
        if continued.starts_with('[') {
            section = true;
        } else if !section && let Some((key, raw)) = continued.trim_start().split_once('=') {
            let key = key
                .trim_end()
                .chars()
                .map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '_' })
                .collect();
            let raw = raw.trim();
            // Penlight converts bare numbers before Kong strips comments.
            let numeric = raw
                .starts_with(|ch: char| ch.is_ascii_digit() || matches!(ch, '+' | '-'))
                .then(|| number(raw.strip_suffix(" kB").unwrap_or(raw)))
                .flatten();
            let value = if let Some(number) = numeric {
                number.to_string()
            } else {
                let comment = raw
                    .as_bytes()
                    .iter()
                    .enumerate()
                    .find_map(|(i, &byte)| {
                        (byte == b'#' && (i == 0 || raw.as_bytes()[i - 1] != b'\\')).then_some(i)
                    })
                    .unwrap_or(raw.len());
                raw[..comment].trim_end().replace("\\#", "#")
            };
            result.insert(key, value);
        }
        continued.clear();
    }
    result
}

pub struct Settings {
    defaults: Properties,
    explicit: Properties,
    unsupported: BTreeSet<String>,
    pub node_mode: bool,
}

impl Settings {
    pub fn merge(
        file: &str,
        has_file: bool,
        legacy_cli: bool,
        env: impl IntoIterator<Item = (String, String)>,
    ) -> Self {
        let mut defaults = read_file(DEFAULTS);
        for value in defaults.values_mut().filter(|v| *v == "NONE") {
            value.clear();
        }
        let mut explicit = read_file(file);
        for (name, value) in env {
            if let Some(key) = name.strip_prefix("KONG_") {
                let key = key.to_ascii_lowercase();
                if (defaults.contains_key(&key)
                    || dynamic(&key)
                    || matches!(
                        key.as_str(),
                        "client_max_body_size" | "nginx_client_max_body_size"
                    )
                    || ALIASES.iter().any(|&(from, _)| from == key))
                    && name == format!("KONG_{}", key.to_ascii_uppercase())
                {
                    explicit.insert(key, value);
                }
            }
        }
        let node_mode = explicit
            .get("role")
            .is_some_and(|role| role.trim() == "control_plane")
            || has_file
            || !legacy_cli
            || explicit.keys().any(|name| {
                !matches!(
                    name.as_str(),
                    "role"
                        | "router_flavor"
                        | "kyorux_plugin_defaults"
                        | "kyorux_plugin_dir"
                        | "kyorux_plugin_memory"
                        | "kyorux_plugin_cpu_ms"
                        | "kyorux_plugin_instances"
                        | "kyorux_plugin_http_allow"
                        | "kyorux_plugin_http_connect_timeout_ms"
                        | "kyorux_plugin_http_timeout_ms"
                        | "kyorux_plugin_http_calls"
                        | "kyorux_plugin_counter_entries"
                        | "kyorux_plugin_counter_size"
                        | "kyorux_pre_auth_body_limit"
                        | "headers"
                        | "admin_listen"
                        | "admin_gui_url"
                        | "kyorux_admin_auth"
                        | "kyorux_admin_allowed_hosts"
                        | "kyorux_admin_auth_tokens"
                        | "kyorux_admin_auth_token"
                        | "kyorux_admin_auth_tokens_file"
                        | "kyorux_admin_exposure"
                        | "kyorux_admin_audit_log"
                        | "kyorux_admin_audit_reads"
                        | "stream_listen"
                        | "cluster_control_plane"
                        | "cluster_cert"
                        | "cluster_cert_key"
                        | "cluster_mtls"
                        | "cluster_ca_cert"
                        | "cluster_server_name"
                        | "tracing_instrumentations"
                        | "tracing_sampling_rate"
                        | "untrusted_lua"
                        | "untrusted_lua_sandbox_requires"
                        | "untrusted_lua_sandbox_environment"
                        | "opentelemetry_tracing"
                        | "opentelemetry_tracing_sampling_rate"
                )
            });
        if !node_mode {
            for (key, value) in [
                ("database", "off"),
                ("proxy_listen", "0.0.0.0:8000 reuseport"),
                ("admin_listen", "off"),
                ("status_listen", "off"),
                ("headers", "off"),
                ("log_level", "info"),
            ] {
                defaults.insert(key.into(), value.into());
            }
        }
        for &(from, to) in ALIASES {
            if let Some(value) = explicit.get(from).cloned() {
                explicit.entry(to.into()).or_insert(value);
            }
        }
        Self {
            defaults,
            explicit,
            unsupported: BTreeSet::new(),
            node_mode,
        }
    }

    pub fn has(&self, key: &str) -> bool {
        self.explicit.contains_key(key)
    }

    pub fn get(&self, key: &str) -> &str {
        self.explicit
            .get(key)
            .or_else(|| self.defaults.get(key))
            .map_or("", |v| v.trim())
    }

    pub fn set(&mut self, key: &str, value: impl Into<String>) {
        self.explicit.insert(key.into(), value.into());
    }

    pub fn list(&self, key: &str) -> Vec<&str> {
        list(self.get(key)).collect()
    }

    pub fn number(&self, key: &str) -> Option<f64> {
        number(self.get(key))
    }

    pub fn warn(&mut self, key: &str) {
        self.unsupported.insert(key.into());
    }

    pub fn admin_configuration(&self, supported: &[&str]) -> BTreeMap<String, String> {
        supported
            .iter()
            // Replace credentials before passing settings to the Admin snapshot.
            .filter(|&&key| {
                !matches!(
                    key,
                    "kyorux_admin_auth_token"
                        | "kyorux_admin_auth_tokens"
                        | "kyorux_credential_encryption_key"
                        | "request_debug_token"
                )
            })
            .map(|key| ((*key).to_owned(), self.get(key).to_owned()))
            .chain(
                self.explicit
                    .iter()
                    .filter(|(key, _)| {
                        matches!(
                            key.as_str(),
                            "pg_password"
                                | "pg_ro_password"
                                | "proxy_server"
                                | "kyorux_credential_encryption_key"
                                | "kyorux_admin_auth_tokens"
                                | "request_debug_token"
                        )
                    })
                    .map(|(key, _)| (key.clone(), "******".to_owned())),
            )
            .collect()
    }

    pub fn finish(mut self, supported: &[&str]) -> Vec<String> {
        for key in self.explicit.keys() {
            // Foreground operation matches Pingora and permits standard-stream audit logs.
            if matches!(key.as_str(), "nginx_daemon" | "nginx_main_daemon")
                && self.get("nginx_main_daemon") == "off"
            {
                continue;
            }
            let original_alias = ALIASES
                .iter()
                .any(|&(from, to)| from == key && supported.contains(&to));
            let generated_alias = ALIASES
                .iter()
                .any(|&(from, to)| to == key && self.has(from));
            if !supported.contains(&key.as_str()) && !original_alias && !generated_alias {
                self.unsupported.insert(key.clone());
            }
        }
        self.unsupported.into_iter().collect()
    }

    pub fn vault_properties(&self) -> Properties {
        self.explicit
            .iter()
            .filter(|(key, _)| key.starts_with("vault_"))
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect()
    }

    pub fn resolve_vaults(
        &mut self,
        vault: &kyorux_pdk::BuildSettings,
        supported: &[&str],
        redactions: &mut Redactions,
    ) -> Result<(), String> {
        for (key, value) in &mut self.explicit {
            if !supported.contains(&key.as_str()) || !value.contains("{vault://") {
                continue;
            }
            let mut resolve = |value: &str| -> Result<String, String> {
                let value = value.trim();
                let resolved = vault.resolve_reference(value.to_owned())?;
                if value.starts_with("{vault://") && value.ends_with('}') {
                    redactions.add(&resolved);
                    if key.ends_with("ssl_ciphers")
                        || key.ends_with("ssl_protocols")
                        || key.ends_with("ssl_conf_command")
                    {
                        // OpenSSL diagnostics may name a single skipped selector.
                        for selector in resolved.split([':', ',', ' ', '\t', '\n']) {
                            redactions.add(selector);
                        }
                    } else if ARRAY_PROPERTIES.contains(&key.as_str()) {
                        for item in list(&resolved) {
                            redactions.add(item);
                        }
                    }
                }
                Ok(resolved)
            };
            let resolved = if ARRAY_PROPERTIES.contains(&key.as_str()) {
                list(value)
                    .map(resolve)
                    .collect::<Result<Vec<_>, _>>()
                    .map(|parts| parts.join(","))
            } else {
                resolve(value)
            };
            *value = resolved.map_err(|error| format!("{key}: {error}"))?;
        }
        redactions
            .0
            .sort_unstable_by_key(|value| std::cmp::Reverse(value.len()));
        Ok(())
    }
}

fn dynamic(key: &str) -> bool {
    NAMESPACES
        .iter()
        .any(|prefix| key.starts_with(prefix) && key.len() > prefix.len())
}

pub fn list(value: &str) -> impl Iterator<Item = &str> {
    (!value.trim().is_empty())
        .then_some(value)
        .into_iter()
        .flat_map(|value| value.split(',').map(str::trim))
}

pub fn boolean(value: &str) -> bool {
    matches!(value, "on" | "true")
}

pub fn number(input: &str) -> Option<f64> {
    if let Some(hex) = input
        .strip_prefix("0x")
        .or_else(|| input.strip_prefix("0X"))
    {
        return u64::from_str_radix(hex, 16).ok().map(|n| n as f64);
    }
    input.parse::<f64>().ok().filter(|n| n.is_finite())
}

pub fn validate_enum(key: &str, value: &str, allowed: &[&str]) -> Result<(), String> {
    if !allowed.contains(&value) {
        let value = if value.is_empty() { "nil" } else { value };
        return Err(format!(
            "{key} has an invalid value: '{value}' ({})",
            allowed.join(", ")
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_values_follow_penlight_and_kong_comment_rules() {
        let file = r#"
# A full-line comment
; Another comment
prefix = /var/run/kong # comment
proxy_access_log = "/path with spaces/access.log"
vault_env_prefix = path\#name # comment
proxy_listen = 0.0.0.0:8000,\
    [::1]:8443 ssl http2
nginx_http_client_max_body_size = 24m
ssl_session_timeout = 1h 30m
dns_valid_ttl = 5e1
headers =
"#;
        let values = read_file(file);
        assert_eq!(values["prefix"], "/var/run/kong");
        assert_eq!(
            values["proxy_access_log"],
            "\"/path with spaces/access.log\""
        );
        assert_eq!(values["vault_env_prefix"], "path#name");
        assert_eq!(
            list(&values["proxy_listen"]).collect::<Vec<_>>(),
            ["0.0.0.0:8000", "[::1]:8443 ssl http2"]
        );
        assert_eq!(values["nginx_http_client_max_body_size"], "24m");
        assert_eq!(values["ssl_session_timeout"], "1h 30m");
        assert_eq!(values["dns_valid_ttl"], "50");
        assert_eq!(values["headers"], "");
        assert_eq!(
            list("one,,three,").collect::<Vec<_>>(),
            ["one", "", "three", ""]
        );
        assert!(boolean("on") && boolean("true"));
        assert!(!boolean("yes") && !boolean("ON"));
    }

    #[test]
    fn hardening_options_keep_legacy_defaults() {
        let env = [
            ("KONG_KYORUX_PRE_AUTH_BODY_LIMIT", "65536"),
            ("KONG_KYORUX_ADMIN_ALLOWED_HOSTS", "admin.test"),
        ]
        .map(|(key, value)| (key.to_owned(), value.to_owned()));
        let settings = Settings::merge("", false, true, env);
        assert!(!settings.node_mode);
        assert_eq!(settings.get("kyorux_pre_auth_body_limit"), "65536");
        assert_eq!(settings.get("kyorux_admin_allowed_hosts"), "admin.test");
    }

    #[test]
    fn sources_merge_before_aliases_and_defaults() {
        let env = [
            ("KONG_PREFIX", " /var/env#literal "),
            ("KONG_LOG_LEVEL", "debug"),
            ("KONG_DNS_RESOLVER", ""),
            ("KONG_NGINX_HTTP_CLIENT_MAX_BODY_SIZE", "16m"),
            ("KONG_DNS_ORDER", "AAAA, A"),
            ("KONG_UNKNOWN_VAR", "ignored"),
        ]
        .map(|(key, value)| (key.to_owned(), value.to_owned()));
        let mut settings = Settings::merge(
            "prefix = /var/file\nlog_level = error\ndns_resolver = 127.0.0.1\nnginx_worker_processes = 2\n",
            true,
            false,
            env,
        );
        assert_eq!(settings.get("prefix"), "/var/env#literal");
        assert_eq!(settings.get("log_level"), "debug");
        assert_eq!(settings.get("database"), "postgres");
        assert!(settings.list("dns_resolver").is_empty());
        assert_eq!(settings.list("dns_order"), ["AAAA", "A"]);
        assert_eq!(settings.get("nginx_main_worker_processes"), "2");
        assert!(!settings.has("unknown_var"));
        settings.set("log_level", "info");
        assert_eq!(settings.get("log_level"), "info");
        assert_eq!(
            settings.finish(&[
                "prefix",
                "log_level",
                "dns_resolver",
                "dns_order",
                "nginx_main_worker_processes"
            ]),
            ["nginx_http_client_max_body_size"]
        );
    }
}
