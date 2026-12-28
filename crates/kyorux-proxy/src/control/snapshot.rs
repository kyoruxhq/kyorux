use std::collections::{BTreeMap, HashSet};

use kyorux_config::{Algorithm, Config, HashInput, NetworkSpec, Protocol, Target, Upstream};
pub(super) use kyorux_pdk::schema::descriptor::{field, populate};
use kyorux_pdk::{DefaultsProfile, schema::descriptor::fields};
use serde_json::{Map, Value, json};

use super::schema::{entity_schema, plugin_schema};
use crate::revision::protocol_name;

#[derive(Clone, Default)]
pub(crate) struct Snapshot {
    rows: BTreeMap<&'static str, Vec<Value>>,
    expires: BTreeMap<String, tokio::time::Instant>,
    nested_consumer_plugins: HashSet<String>,
}

impl Snapshot {
    pub(crate) fn set_expirations(&mut self, expires: BTreeMap<String, tokio::time::Instant>) {
        self.expires = expires;
    }

    pub(super) fn inherit(&mut self, snapshot: &Self, entities: &[&str]) {
        for &name in entities {
            if let Some((&name, rows)) = snapshot.rows.get_key_value(name) {
                self.rows.insert(name, rows.clone());
            }
        }
    }

    pub(super) fn is_live(&self, row: &Value) -> bool {
        row["id"]
            .as_str()
            .and_then(|id| self.expires.get(id))
            .is_none_or(|expires| *expires > tokio::time::Instant::now())
    }

    pub(super) fn materialize(&self, row: &Value) -> Value {
        let mut row = row.clone();
        // Kong projects deprecated Redis shorthands on Admin reads. Keep
        // these aliases out of the stored record and declarative export.
        if matches!(
            row["name"].as_str(),
            Some("rate-limiting" | "response-ratelimiting")
        ) && let Some(config) = row.get_mut("config").and_then(Value::as_object_mut)
            && let Some(Value::Object(redis)) = config.get("redis").cloned()
        {
            for (field, value) in redis {
                config.entry(format!("redis_{field}")).or_insert(value);
            }
        }
        if row.get("ttl").is_some()
            && let Some(at) = row["id"].as_str().and_then(|id| self.expires.get(id))
        {
            row["ttl"] = json!(
                at.saturating_duration_since(tokio::time::Instant::now())
                    .as_secs()
            );
        }
        row
    }

    pub(crate) fn tagged_rows(&self) -> impl Iterator<Item = (&str, &Value)> {
        self.rows
            .iter()
            .flat_map(|(&name, rows)| rows.iter().map(move |row| (name, row)))
    }

    pub(crate) fn build(
        config: &Config,
        defaults: DefaultsProfile,
        folder: &kyorux_wasm::PluginSet,
    ) -> Self {
        let mut snapshot = Self::default();
        for entity in [
            "certificates",
            "ca_certificates",
            "key_sets",
            "keys",
            "oauth2_credentials",
            "oauth2_tokens",
            "vaults",
        ] {
            for row in config.admin_rows(entity) {
                snapshot.insert(entity, row.clone());
            }
        }
        for row in config.services() {
            snapshot.insert(
                "services",
                json!({
                    "id": row.id, "name": row.name, "protocol": protocol_name(row.protocol),
                    "host": row.host, "port": row.port, "path": row.path, "enabled": row.enabled,
                    "retries": row.retries, "connect_timeout": row.connect_timeout,
                    "write_timeout": row.write_timeout, "read_timeout": row.read_timeout,
                    "tls_verify": row.tls_verify, "tls_verify_depth": row.tls_verify_depth,
                    "client_certificate": foreign(row.client_certificate), "ca_certificates": row.ca_certificates,
                    "tags": row.tags, "created_at": row.created_at, "updated_at": row.updated_at,
                }),
            );
        }
        let route_fields: BTreeMap<_, _> = config
            .admin_rows("routes")
            .iter()
            .filter_map(|row| row["id"].as_str().zip(row["empty_fields"].as_object()))
            .collect();
        for row in config.routes() {
            let mut value = json!({
                "id": row.id, "name": row.name, "service": foreign(row.service),
                "protocols": protocols(&row.protocols), "tags": row.tags,
                "https_redirect_status_code": row.https_redirect_status_code,
                "strip_path": row.strip_path, "preserve_host": row.preserve_host,
                "request_buffering": row.request_buffering, "response_buffering": row.response_buffering,
                "hosts": row.hosts, "paths": nullable(&row.paths), "methods": nullable(&row.methods),
                "headers": (!row.headers.is_empty()).then_some(&row.headers), "snis": nullable(&row.snis),
                "sources": networks(&row.sources), "destinations": networks(&row.destinations),
                "regex_priority": row.regex_priority, "path_handling": row.path_handling,
                "created_at": row.created_at, "updated_at": row.updated_at,
            });
            if config.router_flavor() == kyorux_config::RouterFlavor::Expressions {
                value["expression"] = json!(row.expression);
                value["priority"] = json!(row.priority);
            }
            if !route_fields.is_empty()
                && let Some(fields) = route_fields.get(row.id.to_string().as_str())
            {
                value
                    .as_object_mut()
                    .expect("route object")
                    .extend((*fields).clone());
            }
            snapshot.insert("routes", value);
        }
        for row in config.consumers() {
            snapshot.insert(
                "consumers",
                json!({
                    "id": row.id, "username": row.username, "custom_id": row.custom_id,
                    "tags": row.tags, "created_at": row.created_at, "updated_at": row.updated_at,
                }),
            );
        }
        for row in config.plugins() {
            let schema = plugin_schema(&row.name, defaults, folder);
            if row.declarative_path.starts_with("consumers[")
                && schema
                    .and_then(|schema| field(schema, "consumer"))
                    .and_then(|spec| spec.get("eq"))
                    .is_some_and(Value::is_null)
            {
                snapshot.nested_consumer_plugins.insert(row.id.to_string());
            }
            let config_default = Value::Object(Map::new());
            let mut plugin_config = schema
                .and_then(|schema| field(schema, "config"))
                .map_or_else(
                    || row.config.clone(),
                    |config| {
                        if folder.contains(&row.name) {
                            kyorux_pdk::schema::descriptor::populate_plugin_config(
                                Some(&row.config),
                                config,
                            )
                        } else {
                            populate(Some(&row.config), config)
                        }
                    },
                );
            if plugin_config.is_null() && row.config == config_default {
                plugin_config = config_default;
            }
            if matches!(row.name.as_str(), "pre-function" | "post-function")
                && let Some(map) = plugin_config.as_object_mut()
                && let Some(functions) = map.remove("functions")
                && !functions.is_null()
            {
                map.insert("access".into(), functions);
            }
            let protocols = protocols(&row.protocols);
            snapshot.insert(
                "plugins",
                json!({
                    "id": row.id, "name": row.name, "instance_name": row.instance_name,
                    "service": foreign(row.service), "route": foreign(row.route),
                    "consumer": foreign(row.consumer), "config": plugin_config,
                    "protocols": protocols, "enabled": row.enabled, "tags": row.tags,
                    "created_at": row.created_at, "updated_at": row.updated_at,
                }),
            );
        }
        for row in config.keyauth_credentials() {
            let mut entity = json!({
                "id": row.id, "key": row.key, "consumer": foreign(Some(row.consumer)),
                "tags": row.tags, "created_at": row.created_at,
            });
            if let Some(ttl) = &row.expires_at {
                entity["ttl"] = json!(ttl);
                let timestamp = ttl.as_f64().unwrap_or_default();
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default();
                if let Ok(remaining) = std::time::Duration::try_from_secs_f64(
                    (timestamp.ceil() - now.as_secs_f64()).max(0.0),
                ) && let Some(expires) = tokio::time::Instant::now().checked_add(remaining)
                {
                    snapshot.expires.insert(row.id.to_string(), expires);
                }
            }
            snapshot.insert("keyauth_credentials", entity);
        }
        for row in config.basicauth_credentials() {
            snapshot.insert("basicauth_credentials", json!({
                "id": row.id, "username": row.username, "password": row.password_hash,
                "consumer": foreign(Some(row.consumer)), "tags": row.tags, "created_at": row.created_at,
            }));
        }
        for row in config.hmacauth_credentials() {
            snapshot.insert("hmacauth_credentials", json!({
                "id": row.id, "username": row.username, "secret": row.secret,
                "consumer": foreign(Some(row.consumer)), "tags": row.tags, "created_at": row.created_at,
            }));
        }
        for row in config.jwt_secrets() {
            snapshot.insert("jwt_secrets", json!({
                "id": row.id, "key": row.key, "secret": row.secret, "rsa_public_key": row.rsa_public_key,
                "algorithm": row.algorithm, "consumer": foreign(Some(row.consumer)),
                "tags": row.tags, "created_at": row.created_at,
            }));
        }
        for row in config.acls() {
            snapshot.insert(
                "acls",
                json!({
                    "id": row.id, "group": row.group, "consumer": foreign(Some(row.consumer)),
                    "tags": row.tags, "created_at": row.created_at,
                }),
            );
        }
        for row in config.snis() {
            snapshot.insert(
                "snis",
                json!({
                    "id": row.id, "name": row.name, "certificate": foreign(Some(row.certificate)),
                    "tags": row.tags, "created_at": row.created_at, "updated_at": row.updated_at,
                }),
            );
        }
        for row in config.upstreams() {
            snapshot.insert("upstreams", upstream(row));
        }
        for row in config.targets() {
            snapshot.insert("targets", json!({
                "id": row.id, "target": target_authority(row), "upstream": foreign(Some(row.upstream)),
                "weight": row.weight, "tags": row.tags,
                "created_at": number(row.created_at), "updated_at": number(row.updated_at),
            }));
        }
        for rows in snapshot.rows.values_mut() {
            rows.sort_unstable_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
        }
        snapshot
    }

    pub(crate) fn insert(&mut self, entity: &'static str, row: Value) {
        self.rows.entry(entity).or_default().push(row);
    }

    pub(crate) fn insert_oauth2_token(&mut self, mut row: Value) {
        if let Some(remaining) = row
            .as_object_mut()
            .unwrap()
            .remove("ttl_remaining")
            .and_then(|value| value.as_f64())
            && let Ok(duration) = std::time::Duration::try_from_secs_f64(remaining.max(0.0))
            && let Some(at) = tokio::time::Instant::now().checked_add(duration)
        {
            self.expires
                .insert(row["id"].as_str().unwrap().to_owned(), at);
        }
        self.insert(super::entities::OAUTH2_TOKENS, row);
    }

    pub(crate) fn rows(&self, entity: &str) -> &[Value] {
        self.rows.get(entity).map_or(&[], Vec::as_slice)
    }

    pub(super) fn import_result(&self) -> Value {
        Value::Object(
            self.rows
                .iter()
                .filter_map(|(&name, rows)| {
                    let entities: Map<_, _> = rows
                        .iter()
                        .filter_map(|row| {
                            let id = row.get("id")?.as_str()?;
                            let mut entity = row.as_object()?.clone();
                            entity.remove("ws_id");
                            Some((id.to_owned(), Value::Object(entity)))
                        })
                        .collect();
                    (!entities.is_empty()).then(|| (name.to_owned(), Value::Object(entities)))
                })
                .collect(),
        )
    }

    /// Replaces foreign objects with the ID strings of the declarative format.
    pub(crate) fn export_row(entity: &str, row: &Value) -> Value {
        let mut row = row.clone();
        for (name, spec) in entity_schema(entity).into_iter().flat_map(fields) {
            if spec["type"] == "foreign"
                && let Some(id) = row[name].get("id")
            {
                row[name] = id.clone();
            }
        }
        row
    }

    pub(super) fn export(&self) -> String {
        let mut document = String::from("_transform: false\n_format_version: '3.0'\n");
        let is_nested = |row: &Value| {
            row["id"]
                .as_str()
                .is_some_and(|id| self.nested_consumer_plugins.contains(id))
        };
        let mut nested = BTreeMap::<_, Vec<Value>>::new();
        if !self.nested_consumer_plugins.is_empty() {
            for plugin in self.rows("plugins").iter().filter(|row| is_nested(row)) {
                if let Some(consumer) = plugin["consumer"]["id"].as_str() {
                    let mut row = Self::export_row("plugins", plugin);
                    row.as_object_mut().unwrap().remove("consumer");
                    nested.entry(consumer).or_default().push(row);
                }
            }
        }
        for (entity, rows) in &self.rows {
            let mut rows: Vec<_> = rows
                .iter()
                .filter(|row| *entity != "plugins" || !is_nested(row))
                .map(|row| Self::export_row(entity, row))
                .collect();
            if *entity == "consumers" && !nested.is_empty() {
                for consumer in &mut rows {
                    if let Some(plugins) = consumer["id"].as_str().and_then(|id| nested.remove(id))
                    {
                        consumer["plugins"] = json!(plugins);
                    }
                }
            }
            document.push_str(
                &serde_norway::to_string(&json!({(*entity): rows}))
                    .expect("entity JSON is serializable as YAML"),
            );
        }
        document
    }
}

fn nullable<T>(items: &[T]) -> Option<&[T]> {
    (!items.is_empty()).then_some(items)
}

fn foreign(id: Option<uuid::Uuid>) -> Option<Value> {
    id.map(|id| json!({"id": id}))
}

fn protocols(protocols: &[Protocol]) -> Vec<&'static str> {
    protocols.iter().copied().map(protocol_name).collect()
}

fn networks(items: &[NetworkSpec]) -> Option<Vec<Value>> {
    nullable(items).map(|items| {
        items
            .iter()
            .map(|item| {
                let mut item_value = json!({});
                if let Some(ip) = &item.ip {
                    item_value["ip"] = json!(ip);
                }
                if let Some(port) = item.port {
                    item_value["port"] = json!(port);
                }
                item_value
            })
            .collect()
    })
}

pub(in crate::control) fn target_authority(target: &Target) -> String {
    if target.host.contains(':') && !target.host.starts_with('[') {
        format!("[{}]:{}", target.host, target.port)
    } else {
        format!("{}:{}", target.host, target.port)
    }
}

fn number(value: f64) -> Value {
    if value.fract() == 0.0 && value >= 0.0 && value < u64::MAX as f64 {
        json!(value as u64)
    } else {
        json!(value)
    }
}

fn upstream(row: &Upstream) -> Value {
    let health = &row.healthchecks;
    let active = &health.active;
    let passive = &health.passive;
    let algorithm = match row.algorithm {
        Algorithm::RoundRobin => "round-robin",
        Algorithm::ConsistentHashing => "consistent-hashing",
        Algorithm::LeastConnections => "least-connections",
        Algorithm::Latency => "latency",
    };
    let mut value = json!({
        "id": row.id, "name": row.name, "algorithm": algorithm, "slots": row.slots,
        "host_header": row.host_header, "use_srv_name": row.use_srv_name, "client_certificate": foreign(row.client_certificate),
        "healthchecks": {
            "threshold": number(health.threshold),
            "active": {
                "type": active.kind,
                "timeout": number(active.timeout.as_secs_f64()), "concurrency": active.concurrency,
                "http_path": active.http_path, "https_verify_certificate": active.https_verify_certificate, "https_sni": active.https_sni,
                "headers": (!active.headers.is_empty()).then_some(&active.headers),
                "healthy": {
                    "interval": number(active.healthy_interval.as_secs_f64()), "successes": active.thresholds.successes,
                    "http_statuses": active.thresholds.healthy_statuses,
                },
                "unhealthy": {
                    "interval": number(active.unhealthy_interval.as_secs_f64()), "http_failures": active.thresholds.http_failures,
                    "tcp_failures": active.thresholds.tcp_failures, "timeouts": active.thresholds.timeouts,
                    "http_statuses": active.thresholds.unhealthy_statuses,
                },
            },
            "passive": {
                "type": health.passive_type,
                "healthy": { "successes": passive.successes, "http_statuses": passive.healthy_statuses },
                "unhealthy": {
                    "http_failures": passive.http_failures, "tcp_failures": passive.tcp_failures,
                    "timeouts": passive.timeouts, "http_statuses": passive.unhealthy_statuses,
                },
            },
        },
        "tags": row.tags, "created_at": row.created_at, "updated_at": row.updated_at,
    });
    for (field, input) in [
        ("hash_on", &row.hash_on),
        ("hash_fallback", &row.hash_fallback),
    ] {
        for suffix in ["header", "query_arg", "uri_capture"] {
            value[format!("{field}_{suffix}")] = Value::Null;
        }
        let (mode, option) = match input {
            HashInput::None => ("none", None),
            HashInput::Consumer => ("consumer", None),
            HashInput::Ip => ("ip", None),
            HashInput::Path => ("path", None),
            HashInput::Header(s) => ("header", Some(s)),
            HashInput::Cookie { .. } => ("cookie", None),
            HashInput::QueryArg(s) => ("query_arg", Some(s)),
            HashInput::UriCapture(s) => ("uri_capture", Some(s)),
        };
        value[field] = json!(mode);
        if let Some(option) = option {
            value[format!("{field}_{mode}")] = json!(option);
        }
    }
    let cookie = [&row.hash_on, &row.hash_fallback]
        .into_iter()
        .find_map(|input| match input {
            HashInput::Cookie { name, path } => Some((name.as_str(), path.as_str())),
            _ => None,
        });
    value["hash_on_cookie"] = json!(cookie.map(|(name, _)| name));
    value["hash_on_cookie_path"] = json!(cookie.map_or("/", |(_, path)| path));
    value
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_schema_and_entity_share_the_runtime_default() {
        let config = Config::parse("_format_version: '3.0'\nplugins: [{name: session}]").unwrap();
        let secret = kyorux_plugins::session::default_secret().unwrap();
        assert_eq!(secret.len(), 44);
        assert!(secret.bytes().all(|byte| byte.is_ascii_alphanumeric()));
        for defaults in [DefaultsProfile::Kyorux, DefaultsProfile::Kong] {
            let schema = super::super::schema::bundled_plugin_schema("session", defaults).unwrap();
            let record = field(schema, "config").unwrap();
            assert_eq!(field(record, "secret").unwrap()["default"], secret);
            let snapshot = Snapshot::build(&config, defaults, &Default::default());
            assert_eq!(snapshot.rows("plugins")[0]["config"]["secret"], secret);
        }
    }

    #[test]
    fn proxy_cache_policy_defaults_follow_the_profile() {
        for (defaults, respect, cookies) in [
            (DefaultsProfile::Kyorux, true, false),
            (DefaultsProfile::Kong, false, true),
        ] {
            let schema =
                super::super::schema::bundled_plugin_schema("proxy-cache", defaults).unwrap();
            let config = populate(
                Some(&json!({"strategy": "memory"})),
                field(schema, "config").unwrap(),
            );
            assert_eq!(config["respect_authorization"], respect);
            assert_eq!(config["cache_set_cookie"], cookies);
        }
    }

    #[test]
    fn rust_only_plugin_fields_are_exposed_but_only_exported_when_set() {
        use super::super::schema::{ALTERNATE_SCHEMAS, SCHEMAS};

        let expected = [
            ("acme", "kyorux_max_dynamic_orders_per_hour", json!(50)),
            ("acme", "kyorux_require_dynamic_route", json!(true)),
            ("aws-lambda", "ssl_verify", json!(true)),
            ("http-log", "ssl_verify", json!(false)),
            ("tcp-log", "ssl_verify", json!(false)),
        ];
        for defaults in [DefaultsProfile::Kyorux, DefaultsProfile::Kong] {
            let names: std::collections::BTreeSet<_> = SCHEMAS
                .keys()
                .chain(ALTERNATE_SCHEMAS.keys())
                .filter_map(|path| path.strip_prefix("plugins/"))
                .collect();
            let mut actual = Vec::new();
            for name in names {
                let record = field(
                    super::super::schema::bundled_plugin_schema(name, defaults).unwrap(),
                    "config",
                )
                .unwrap();
                for (key, spec) in fields(record) {
                    if spec["rust_only"] == true {
                        actual.push((name, key, spec["default"].clone()));
                    }
                }
            }
            actual.sort_by_key(|(name, key, _)| (*name, *key));
            assert_eq!(actual, expected);

            for (name, key, default) in &expected {
                let record = field(
                    super::super::schema::bundled_plugin_schema(name, defaults).unwrap(),
                    "config",
                )
                .unwrap();
                // The same population function is used for Admin writes and snapshot reads.
                assert!(populate(Some(&json!({})), record).get(key).is_none());
                // Explicit values equal to the default must survive too.
                let alternate = match default {
                    Value::Bool(value) => json!(!value),
                    _ => json!(0),
                };
                for supplied in [
                    json!({}),
                    json!({(*key): null}),
                    json!({(*key): default}),
                    json!({(*key): alternate}),
                ] {
                    let config = Config::parse(
                        &json!({
                            "_format_version": "3.0",
                            "plugins": [{"name": name, "config": supplied}]
                        })
                        .to_string(),
                    )
                    .unwrap();
                    let snapshot = Snapshot::build(&config, defaults, &Default::default());
                    let row = &snapshot.rows("plugins")[0]["config"];
                    let expected = supplied.get(key).filter(|value| !value.is_null());
                    assert_eq!(row.get(key), expected);
                    let export: Value = serde_norway::from_str(&snapshot.export()).unwrap();
                    assert_eq!(export["plugins"][0]["config"].get(key), expected);
                }
            }
        }
    }

    #[test]
    fn export_preserves_nested_consumer_plugins() {
        let config = Config::parse(
            "_format_version: '3.0'\nconsumers:\n  - username: member\n    plugins: [{name: acl, config: {allow: [staff]}}, {name: jwt}]",
        ).unwrap();
        let snapshot = Snapshot::build(&config, DefaultsProfile::Kyorux, &Default::default());
        let exported = Config::parse(&snapshot.export()).unwrap();
        assert_eq!(exported.plugins().len(), 2);
        assert!(
            exported
                .plugins()
                .iter()
                .all(|plugin| plugin.declarative_path.starts_with("consumers["))
        );
    }

    #[test]
    fn declarative_export_round_trips_foreign_ids_and_transformed_credentials() {
        let config = Config::parse(
            r#"
_format_version: '3.0'
services:
- name: backend
  host: example.test
  tags: []
  routes:
  - name: route
    paths: [/api]
    snis: []
upstreams:
- name: pool
  targets: [{target: '127.0.0.1:8000'}]
consumers:
- username: alice
  basicauth_credentials:
  - username: alice
    password: test-password
plugins:
- name: session
  config:
    secret: '{vault://env/session-secret}'
"#,
        )
        .unwrap();
        let exported =
            Snapshot::build(&config, DefaultsProfile::Kyorux, &Default::default()).export();
        let document: Value = serde_norway::from_str(&exported).unwrap();
        assert_eq!(document["_format_version"], "3.0");
        assert_eq!(document["_transform"], false);
        assert_eq!(
            document["routes"][0]["service"],
            config.services()[0].id.to_string()
        );
        assert_eq!(document["services"][0]["tags"], json!([]));
        assert_eq!(document["routes"][0]["snis"], json!([]));
        assert_eq!(
            document["targets"][0]["upstream"],
            config.upstreams()[0].id.to_string()
        );
        assert_eq!(
            document["basicauth_credentials"][0]["password"],
            config.basicauth_credentials()[0].password_hash,
        );
        assert_eq!(
            document["plugins"][0]["config"]["secret"],
            "{vault://env/session-secret}",
        );
        let restored = Config::parse(&exported).unwrap();
        assert_eq!(restored.services()[0].id, config.services()[0].id);
        assert_eq!(
            restored.basicauth_credentials()[0].password_hash,
            config.basicauth_credentials()[0].password_hash,
        );
    }
}
