use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use http::{Response, StatusCode};
use serde_json::{Map, Value, json};

use super::page::Query;
use super::{json_response, message};
use crate::{Listener, Revision, StreamListener, reload::Reload};

pub(super) static PLUGINS: LazyLock<BTreeMap<String, Value>> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../admin-fixtures/plugins.json"))
        .expect("valid plugin inventory")
});

const SENSITIVE: &[&str] = &[
    "pg_password",
    "pg_ro_password",
    "proxy_server",
    "declarative_config_string",
    "cluster_cert_key",
    "ssl_cert_key",
    "client_ssl_cert_key",
    "admin_ssl_cert_key",
    "admin_gui_ssl_cert_key",
    "status_ssl_cert_key",
    "debug_ssl_cert_key",
    "request_debug_token",
    "kyorux_credential_encryption_key",
    "kyorux_admin_auth_tokens",
    "kyorux_admin_auth_token",
];

pub(crate) struct Node {
    configuration: Value,
    pub(super) hostname: String,
    pub(super) auth: super::AdminAuth,
    pub(super) headers: crate::EnabledHeaders,
}

impl Node {
    pub(crate) fn new<'a>(
        settings: BTreeMap<String, String>,
        auth: super::AdminAuth,
        headers: crate::EnabledHeaders,
        reload: &Reload,
        listeners: impl Iterator<Item = (&'static str, &'a [Listener])>,
        stream: &[StreamListener],
    ) -> Self {
        let mut configuration: Map<String, Value> =
            serde_json::from_str(include_str!("../../admin-fixtures/configuration.json"))
                .expect("valid oracle node configuration");
        for (key, value) in settings {
            if matches!(key.as_str(), "$refs" | "kyorux_admin_auth_token") {
                continue;
            }
            if value.is_empty() {
                if key != "cluster_dp_labels" && !SENSITIVE.contains(&key.as_str()) {
                    configuration.remove(&key);
                }
                continue;
            }
            let value = if SENSITIVE.contains(&key.as_str()) {
                json!("******")
            } else if key == "admin_gui_url" {
                configuration.insert("admin_gui_origin".into(), json!(auth.origins));
                json!(value.split(',').map(str::trim).collect::<Vec<_>>())
            } else {
                match configuration.get(&key) {
                    Some(Value::Array(_)) => {
                        json!(value.split(',').map(str::trim).collect::<Vec<_>>())
                    }
                    Some(Value::Bool(_)) => json!(matches!(value.as_str(), "on" | "true" | "yes")),
                    Some(Value::Number(_)) => {
                        serde_json::from_str(&value).unwrap_or_else(|_| json!(value))
                    }
                    _ => json!(value),
                }
            };
            configuration.insert(key, value);
        }
        if reload.is_postgres() {
            configuration.insert("database".into(), json!("postgres"));
        }
        let mut vaults = BTreeMap::new();
        if reload.settings.pdk.env_vault {
            vaults.insert("env", true);
        }
        if let Some(custom) = &reload.settings.pdk.custom_vaults {
            vaults.extend(custom.names().iter().map(|name| (name.as_str(), true)));
        }
        configuration.insert("loaded_vaults".into(), json!(vaults));
        for (key, listeners) in listeners {
            let (listen, list) = listener_settings(listeners);
            configuration.insert(format!("{key}_listen"), listen);
            configuration.insert(format!("{key}_listeners"), list);
        }
        let (listen, rows) = if stream.is_empty() {
            (json!(["off"]), json!({}))
        } else {
            (
                json!(stream.iter().map(StreamListener::entry).collect::<Vec<_>>()),
                json!(
                    stream
                        .iter()
                        .map(StreamListener::admin_row)
                        .collect::<Vec<_>>()
                ),
            )
        };
        configuration.insert("stream_listen".into(), listen);
        configuration.insert("stream_listeners".into(), rows);
        configuration.insert(
            "stream_proxy_ssl_enabled".into(),
            json!(stream.iter().any(StreamListener::tls)),
        );
        let hostname = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
        Self {
            configuration: Value::Object(configuration),
            hostname: hostname.trim().to_owned(),
            auth,
            headers,
        }
    }

    pub(super) fn root(
        &self,
        reload: &Reload,
        revision: Option<&Revision>,
        folder: &kyorux_wasm::PluginSet,
    ) -> Value {
        let available: BTreeMap<_, _> = PLUGINS
            .iter()
            .filter(|(name, _)| reload.plugin_loaded(name))
            .map(|(name, metadata)| (name.as_str(), metadata.clone()))
            .chain(folder.factories().map(|factory| {
                (
                    factory.name(),
                    json!({"priority": factory.priority(), "version": factory.version()}),
                )
            }))
            .collect();
        let mut configuration = self.configuration.clone();
        configuration["loaded_plugins"] = json!(
            available
                .keys()
                .map(|name| (name, true))
                .collect::<BTreeMap<_, _>>()
        );
        let mut seen = BTreeSet::new();
        let enabled: Vec<_> = revision
            .into_iter()
            .flat_map(|rev| rev.admin.rows("plugins"))
            .filter_map(|row| row["name"].as_str())
            .filter(|name| seen.insert(*name))
            .collect();
        json!({
            "version": kyorux_plugins::KONG_VERSION,
            "edition": "community",
            "node_id": reload.metrics.node_id(),
            "hostname": self.hostname,
            "tagline": "Welcome to kong",
            "lua_version": concat!("Kyorux Rust ", env!("CARGO_PKG_VERSION")),
            "timers": {"running": 0, "pending": 0},
            "pids": {"master": std::process::id(), "workers": [std::process::id()]},
            "configuration": configuration,
            "plugins": {"available_on_server": available, "enabled_in_cluster": enabled},
        })
    }

    pub(super) fn plugins(
        reload: &Reload,
        folder: &kyorux_wasm::PluginSet,
    ) -> BTreeSet<&'static str> {
        PLUGINS
            .keys()
            .map(String::as_str)
            .filter(|name| reload.plugin_loaded(name))
            .chain(folder.factories().map(|factory| factory.name()))
            .collect()
    }
}

fn listener_settings(listeners: &[Listener]) -> (Value, Value) {
    if listeners.is_empty() {
        return (json!(["off"]), json!({}));
    }
    let mut list = Vec::new();
    let mut listen = Vec::new();
    for listener in listeners {
        let (ip, port) = listener
            .address
            .rsplit_once(':')
            .unwrap_or((&listener.address, ""));
        let port = port.parse::<u16>().ok();
        let mut address = listener.address.clone();
        let ipv6_on = listener.ipv6_only == Some(true);
        let ipv6_off = listener.ipv6_only == Some(false);
        for (flag, enabled) in [
            ("ssl", listener.tls),
            ("http2", listener.http2),
            ("proxy_protocol", listener.proxy_protocol),
            ("reuseport", listener.reuseport),
            ("ipv6only=on", ipv6_on),
            ("ipv6only=off", ipv6_off),
        ] {
            if enabled {
                address.push(' ');
                address.push_str(flag);
            }
        }
        let mut row = json!({
            "ip": ip, "port": port, "ssl": listener.tls, "http2": listener.http2,
            "reuseport": listener.reuseport, "ipv6only=on": ipv6_on, "ipv6only=off": ipv6_off,
            "bind": false, "deferred": false, "proxy_protocol": listener.proxy_protocol,
            "so_keepalive=off": false, "so_keepalive=on": false, "so_keepalive=%w*:%w*:%d*": false,
        });
        if let Some(backlog) = listener.backlog {
            let flag = format!("backlog={backlog}");
            address.push(' ');
            address.push_str(&flag);
            row[flag] = json!(true);
        } else {
            row["backlog=%d+"] = json!(false);
        }
        row["listener"] = json!(address);
        listen.push(address);
        list.push(row);
    }
    (json!(listen), json!(list))
}

pub(super) fn status(
    reload: &Reload,
    revision: Option<&Revision>,
    query: &Query,
) -> Response<Vec<u8>> {
    if let Some(unit) = query.get("unit")
        && !matches!(unit.as_str(), "k" | "K" | "m" | "M" | "g" | "G")
    {
        return message(
            StatusCode::BAD_REQUEST,
            &format!("invalid unit '{unit}' (expected 'k/K', 'm/M', or 'g/G')"),
        );
    }
    if query
        .get("scale")
        .and_then(|scale| scale.parse::<f64>().ok())
        .is_some_and(|scale| scale < 0.0)
    {
        return message(
            StatusCode::BAD_REQUEST,
            "scale must be equal or greater than 0",
        );
    }
    let (accepted, active, requests) = reload.metrics.server_counts();
    let mut body = json!({
            "server": {
                "connections_active": active, "connections_accepted": accepted,
                "connections_handled": accepted, "connections_reading": 0,
                "connections_writing": 0, "connections_waiting": 0,
                "total_requests": requests,
            },
            "memory": {"lua_shared_dicts": {}, "workers_lua_vms": []},
    });
    if let Some(reachable) = reload.database_reachable() {
        body["database"] = json!({"reachable": reachable});
    } else {
        body["configuration_hash"] = if reload.is_data_plane() {
            json!(revision.map(|rev| &rev.hash))
        } else {
            json!(revision.map_or(crate::reload::EMPTY_CONFIG_HASH, |rev| &rev.hash))
        };
    }
    json_response(StatusCode::OK, body)
}
