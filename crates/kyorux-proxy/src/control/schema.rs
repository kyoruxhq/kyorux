use std::collections::BTreeMap;
use std::sync::{Arc, LazyLock};

use kyorux_config::{Config, RouterFlavor};
use kyorux_pdk::{DefaultsProfile, PluginScope, SharedDicts};
use kyorux_wasm::PluginSet;
use serde_json::{Map, Value, json};

use crate::{plugin_call::call, reload::Reload, revision::plugin_factories};
use kyorux_pdk::schema::descriptor::{field, folder_record_errors, record_errors};

type Fixtures = BTreeMap<String, Value>;

pub(super) static SCHEMAS: LazyLock<Fixtures> =
    LazyLock::new(|| load_fixtures(include_str!("../../admin-fixtures/schemas.json")));

pub(super) static ALTERNATE_SCHEMAS: LazyLock<Fixtures> =
    LazyLock::new(|| load_fixtures(include_str!("../../admin-fixtures/schema-variants.json")));

/// The fixtures come from a DB-less node, which has no `cluster` policy.
static CLUSTER_SCHEMAS: LazyLock<Fixtures> = LazyLock::new(|| {
    ["plugins/rate-limiting", "plugins/response-ratelimiting"]
        .into_iter()
        .map(|key| {
            let mut schema = SCHEMAS[key].clone();
            let policy = schema["fields"]
                .as_array_mut()
                .into_iter()
                .flatten()
                .find_map(|field| field.get_mut("config"))
                .and_then(|config| config["fields"].as_array_mut())
                .into_iter()
                .flatten()
                .find_map(|field| field.get_mut("policy"))
                .expect("policy in schema fixture");
            policy["one_of"] = json!(["local", "cluster", "redis"]);
            (key.to_owned(), schema)
        })
        .collect()
});

fn load_fixtures(json: &str) -> Fixtures {
    let mut fixtures: Fixtures = serde_json::from_str(json).expect("valid Admin schema fixtures");
    if let Some(schema) = fixtures.get_mut("plugins/session")
        && let Ok(secret) = kyorux_plugins::session::default_secret()
    {
        let field = schema
            .pointer_mut("/fields/2/config/fields/0/secret")
            .expect("session secret in schema fixture");
        field["default"] = json!(secret);
    }
    fixtures
}

pub(super) fn entities() -> impl Iterator<Item = &'static str> {
    SCHEMAS
        .keys()
        .filter_map(|key| key.strip_prefix("entities/"))
}

pub(super) fn entity_schema(name: &str) -> Option<&'static Value> {
    SCHEMAS.get(&format!("entities/{name}"))
}

pub(super) fn visible_entity_schema(name: &str, flavor: RouterFlavor) -> Option<&'static Value> {
    if name == "routes"
        && let Some(schema) = ALTERNATE_SCHEMAS.get(flavor.as_str())
    {
        return Some(schema);
    }
    entity_schema(name)
}

pub(super) fn bundled_plugin_schema(
    name: &str,
    defaults: DefaultsProfile,
) -> Option<&'static Value> {
    let path = format!("plugins/{name}");
    if matches!(defaults, DefaultsProfile::Kong)
        && let Some(schema) = ALTERNATE_SCHEMAS.get(&path)
    {
        return Some(schema);
    }
    SCHEMAS.get(&path)
}

pub(super) fn plugin_schema<'a>(
    name: &str,
    defaults: DefaultsProfile,
    folder: &'a PluginSet,
) -> Option<&'a Value> {
    bundled_plugin_schema(name, defaults).or_else(|| folder.schema(name))
}

/// The plugin schema as this node publishes and enforces it.
pub(super) fn node_plugin_schema<'a>(
    reload: &Reload,
    name: &str,
    folder: &'a PluginSet,
) -> Option<&'a Value> {
    if reload.pdk().cluster_counters.is_some()
        && let Some(schema) = CLUSTER_SCHEMAS.get(&format!("plugins/{name}"))
    {
        return Some(schema);
    }
    plugin_schema(name, reload.defaults(), folder)
}

pub(super) fn folder_schema_with_protocols(schema: &Value) -> Value {
    let mut schema = schema.clone();
    if field(&schema, "protocols").is_none() {
        // Clients such as decK apply the default from the plugin schema.
        let mut protocols = field(entity_schema("plugins").unwrap(), "protocols")
            .unwrap()
            .clone();
        protocols["elements"]["one_of"] = protocols["default"].clone();
        schema["fields"]
            .as_array_mut()
            .expect("validated folder schema fields")
            .insert(0, json!({"protocols": protocols}));
    }
    schema
}

pub(super) fn vault_schema(name: &str) -> Option<&'static Value> {
    SCHEMAS.get(&format!("vaults/{name}"))
}

pub(super) fn validate(
    reload: &Reload,
    entity: &str,
    input: &Value,
) -> Result<(), Map<String, Value>> {
    let (revision, folder) = reload.revision_and_folder();
    validate_with_revision(reload, &folder, revision.as_deref(), entity, input)
}

pub(super) fn validate_with_revision(
    reload: &Reload,
    folder: &PluginSet,
    revision: Option<&crate::Revision>,
    entity: &str,
    input: &Value,
) -> Result<(), Map<String, Value>> {
    let schema = visible_entity_schema(entity, reload.router_flavor()).expect("known entity");
    let mut violations = record_errors(input, schema, true);
    if entity == "keyauth_credentials"
        && input["key"].is_null()
        && reload
            .settings
            .key_auth_encryption
            .as_ref()
            .is_some_and(|policy| policy.hash_mode())
    {
        violations.insert("key".into(), json!("required field missing"));
    }
    if entity == "services"
        && let Some(host) = input["host"].as_str().filter(|value| !value.is_empty())
        && !kyorux_config::valid_plugin_host(host)
    {
        let port = host.rsplit_once(':').filter(|(name, port)| {
            kyorux_config::valid_plugin_host(name)
                && !port.is_empty()
                && port.bytes().all(|byte| byte.is_ascii_digit())
        });
        let error = if port.is_some() {
            "must not have a port".to_owned()
        } else {
            format!("invalid value: {host}")
        };
        violations.insert("host".into(), json!(error));
    }
    if !violations.is_empty() {
        return Err(violations);
    }

    if entity == "plugins" {
        if let Some(name) = input["name"].as_str() {
            if let Some(plugin) = node_plugin_schema(reload, name, folder)
                .filter(|_| folder.contains(name) || reload.plugin_loaded(name))
            {
                let folder_plugin = folder.contains(name);
                let with_protocols = folder_plugin.then(|| folder_schema_with_protocols(plugin));
                let plugin = with_protocols.as_ref().unwrap_or(plugin);
                let plugin_fields = json!({"fields": plugin["fields"].as_array().into_iter()
                    .flatten().filter(|field| field.get("config").is_none()).collect::<Vec<_>>()});
                let scoped = Value::Object(
                    input
                        .as_object()
                        .into_iter()
                        .flatten()
                        .filter(|(name, _)| field(&plugin_fields, name).is_some())
                        .map(|(name, value)| (name.clone(), value.clone()))
                        .collect(),
                );
                let config_errors = |input: &Value, spec: &Value| {
                    if folder_plugin {
                        folder_record_errors(input, spec)
                    } else {
                        record_errors(input, spec, false)
                    }
                };
                violations.extend(config_errors(&scoped, &plugin_fields));
                if folder_plugin
                    && input["protocols"].as_array().is_some_and(|protocols| {
                        protocols.iter().any(|protocol| {
                            !matches!(protocol.as_str(), Some("grpc" | "grpcs" | "http" | "https"))
                        })
                    })
                {
                    violations.entry("protocols").or_insert_with(|| {
                        json!("WebAssembly plugins support only grpc, grpcs, http and https")
                    });
                }
                let empty = json!({});
                let config = input
                    .get("config")
                    .filter(|value| !value.is_null())
                    .unwrap_or(&empty);
                if let Some(spec) = field(plugin, "config") {
                    let errors = config_errors(config, spec);
                    if !errors.is_empty() {
                        violations.insert("config".to_owned(), Value::Object(errors));
                    }
                }
                if violations.is_empty() && !contains_reference(config) {
                    let dicts = Arc::new(SharedDicts::new());
                    if let Some(factory) = plugin_factories(
                        reload.defaults(),
                        Arc::default(),
                        Arc::default(),
                        &dicts,
                        None,
                        folder,
                    )
                    .find(|factory| factory.name() == name)
                    {
                        let env_vaults = revision
                            .map(|rev| rev.env_vaults.clone())
                            .unwrap_or_default();
                        let result = call(factory.name(), "build", || {
                            reload.pdk().scope(|| {
                                kyorux_pdk::vault::with_env_vaults(env_vaults, || {
                                    factory.build(
                                        config,
                                        PluginScope {
                                            service_id: foreign_id(input, "service"),
                                            route_id: foreign_id(input, "route"),
                                            consumer_id: foreign_id(input, "consumer"),
                                        },
                                    )
                                })
                            })
                        })
                        .unwrap_or_else(|error| {
                            Err(vec![kyorux_pdk::ConfigError::new(
                                "config",
                                format!("{name}: {error}"),
                            )])
                        });
                        if let Err(errors) = result {
                            for error in errors {
                                insert_error(&mut violations, &error.path, &error.message);
                            }
                        }
                    }
                }
            } else {
                violations.insert("name".into(), json!(
                    format!("plugin '{name}' not enabled; add it to the 'plugins' configuration property")
                ));
            }
        }
    } else if entity == "vaults"
        && let Some(name) = input["name"].as_str()
    {
        match vault_schema(name) {
            Some(schema) => {
                let empty = json!({});
                if let Some(config) = field(schema, "config") {
                    let errors =
                        record_errors(input.get("config").unwrap_or(&empty), config, false);
                    if !errors.is_empty() {
                        violations.insert("config".into(), Value::Object(errors));
                    }
                }
            }
            None => {
                violations.insert(
                    "name".into(),
                    json!(format!(
                        "vault '{name}' not enabled; add it to the 'vaults' configuration property"
                    )),
                );
            }
        }
    }

    // The declarative validator provides semantic checks beyond the published
    // schema. Standalone schema validation does not look up foreign rows.
    if violations.is_empty()
        && matches!(
            entity,
            "services"
                | "routes"
                | "consumers"
                | "upstreams"
                | "certificates"
                | "ca_certificates"
                | "vaults"
                | "targets"
                | "snis"
                | "keyauth_credentials"
                | "basicauth_credentials"
                | "hmacauth_credentials"
                | "jwt_secrets"
                | "oauth2_credentials"
                | "acls"
        )
    {
        let mut input = input.clone();
        if input["id"].is_null() {
            input.as_object_mut().unwrap().remove("id");
        }
        if entity == "keyauth_credentials" && input["key"].is_null() {
            input.as_object_mut().unwrap().remove("key");
        }
        if entity == "certificates" {
            // The declarative model uses child entities here. The Admin
            // certificate DAO accepts a transient array of names.
            input.as_object_mut().unwrap().remove("snis");
        }
        let doc = json!({"_format_version": "3.0", entity: [input]});
        let doc = doc.to_string();
        let result =
            if reload.settings.key_auth_encryption.is_some() && entity == "keyauth_credentials" {
                Config::parse_with_protected_key_auth(&doc, reload.router_flavor())
            } else {
                Config::parse_with_flavor(&doc, reload.router_flavor())
            };
        if let Err(errors) = result {
            let prefix = format!("{entity}[0].");
            for error in errors.errors() {
                if let Some(path) = error.path.strip_prefix(&prefix) {
                    let base = path.split(['.', '[']).next().unwrap_or(path);
                    // The CA list is an array of UUIDs rather than a foreign
                    // field. Standalone schema checks have no entity snapshot;
                    // a full candidate build checks every referenced CA.
                    let ca_reference = entity == "services"
                        && base == "ca_certificates"
                        && error.message == "reference does not match a declared entity";
                    if ca_reference
                        || error.message.contains("unsupported")
                        || (entity == "services" && path == "port" && input["port"] == 0)
                        || (field(schema, base).is_some_and(|f| f["type"] == "foreign")
                            && (error.message.contains("reference")
                                || error.message.contains("unknown")
                                || error.message.contains("declared upstream")))
                    {
                        continue;
                    }
                    insert_error(&mut violations, path, &error.message);
                } else if entity == "routes"
                    && error.message == "HTTP routes must set at least one route matching field"
                {
                    let protocol = input["protocols"]
                        .as_array()
                        .and_then(|protocols| protocols.last())
                        .and_then(Value::as_str)
                        .unwrap_or("https");
                    violations.insert("@entity".into(), json!([format!(
                        "must set one of 'methods', 'hosts', 'headers', 'paths', 'snis' when 'protocols' is '{protocol}'"
                    )]));
                } else if entity == "consumers" && error.message == "must set username or custom_id"
                {
                    violations.insert("@entity".into(), json!(["at least one of these fields must be non-empty: 'custom_id', 'username'"]));
                }
            }
        }
    }

    if violations.is_empty() {
        Ok(())
    } else {
        Err(violations)
    }
}

fn foreign_id(input: &Value, name: &str) -> Option<String> {
    input[name]["id"].as_str().map(str::to_owned)
}

fn contains_reference(value: &Value) -> bool {
    match value {
        Value::String(value) => value.starts_with("{vault://") && value.ends_with('}'),
        Value::Object(values) => values.values().any(contains_reference),
        Value::Array(values) => values.iter().any(contains_reference),
        _ => false,
    }
}

fn insert_error(fields: &mut Map<String, Value>, path: &str, message: &str) {
    let end = path.find(['.', '[']).unwrap_or(path.len());
    let (parent, rest) = path.split_at(end);
    if let Some(child) = rest.strip_prefix('.') {
        let field = fields.entry(parent).or_insert_with(|| json!({}));
        if let Some(fields) = field.as_object_mut() {
            insert_error(fields, child, message);
        }
    } else if let Some((index, suffix)) =
        rest.strip_prefix('[').and_then(|rest| rest.split_once(']'))
        && let Ok(index) = index.parse::<usize>()
        && index < 10_000
    {
        let field = fields.entry(parent).or_insert_with(|| json!([]));
        if let Some(errors) = field.as_array_mut() {
            errors.resize(errors.len().max(index + 1), Value::Null);
            if let Some(child) = suffix.strip_prefix('.') {
                if errors[index].is_null() {
                    errors[index] = json!({});
                }
                if let Some(fields) = errors[index].as_object_mut() {
                    insert_error(fields, child, message);
                }
            } else {
                errors[index] = json!(message);
            }
        }
    } else {
        fields.insert(path.to_owned(), json!(message));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::node::PLUGINS;
    use kyorux_pdk::schema::descriptor::populate;

    // Supply required values and satisfy cross-field constraints. Everything
    // else, including nullable fields, comes from the live schema capture.
    fn example(name: &str) -> Value {
        let model = json!({"provider":"openai","name":"gpt-3.5-turbo","options":{"upstream_url":"http://example.test/ai"}});
        match name {
            "acl" => json!({"allow":["test"]}),
            "acme" => json!({"account_email":"admin@example.org"}),
            "ai-prompt-decorator" => {
                json!({"prompts":{"prepend":[{"role":"system","content":"test"}]}})
            }
            "ai-prompt-guard" => json!({"allow_patterns":["test"]}),
            "ai-prompt-template" => json!({"templates":[{"name":"test","template":"{}"}]}),
            "ai-proxy" => json!({"route_type":"llm/v1/chat","model":model}),
            "ai-request-transformer" | "ai-response-transformer" => {
                json!({"prompt":"test","llm":{"route_type":"llm/v1/chat","model":model}})
            }
            "aws-lambda" => json!({"aws_region":"us-east-1","function_name":"test"}),
            "azure-functions" => json!({"appname":"app","functionname":"test"}),
            "file-log" => json!({"path":"/dev/null"}),
            "http-log" => json!({"http_endpoint":"http://example.test/log"}),
            "ip-restriction" => json!({"allow":["127.0.0.1"]}),
            "kyorux-oidc" => json!({"issuer":"https://issuer.test","audiences":["api"]}),
            "ldap-auth" => json!({"ldap_host":"ldap.test","base_dn":"dc=test","attribute":"uid"}),
            "loggly" => json!({"key":"test"}),
            "oauth2" => json!({"provision_key":"test","enable_client_credentials":true}),
            "opentelemetry" => json!({"traces_endpoint":"http://example.test/traces"}),
            "pre-function" | "post-function" => json!({"access":["return"]}),
            "proxy-cache" => json!({"strategy":"memory"}),
            "rate-limiting" => json!({"minute":10}),
            "redirect" => json!({"location":"https://example.test"}),
            "response-ratelimiting" => json!({"limits":{"example":{"minute":10}}}),
            "standard-webhooks" => json!({"secret_v1":"client-secret"}),
            "tcp-log" | "udp-log" => json!({"host":"example.test","port":9999}),
            _ => json!({}),
        }
    }

    #[test]
    fn cluster_policy_is_published_only_with_a_database() {
        for (name, config) in [
            ("rate-limiting", json!({"minute":1,"policy":"cluster"})),
            (
                "response-ratelimiting",
                json!({"limits":{"calls":{"minute":1}},"policy":"cluster"}),
            ),
        ] {
            let policies = |schema: &Value| {
                field(field(schema, "config").unwrap(), "policy").unwrap()["one_of"].clone()
            };
            assert_eq!(
                policies(&SCHEMAS[&format!("plugins/{name}")]),
                json!(["local", "redis"])
            );
            let clustered = &CLUSTER_SCHEMAS[&format!("plugins/{name}")];
            assert_eq!(policies(clustered), json!(["local", "cluster", "redis"]));
            assert!(record_errors(&config, field(clustered, "config").unwrap(), false).is_empty());
        }
    }

    #[tokio::test]
    async fn all_captured_plugin_defaults_load_in_both_profiles() {
        let mut failures = vec![];
        for profile in [DefaultsProfile::Kyorux, DefaultsProfile::Kong] {
            let folder = kyorux_wasm::PluginSet::default();
            let factories = plugin_factories(
                profile,
                Arc::default(),
                Arc::default(),
                &Arc::default(),
                None,
                &folder,
            )
            .map(|f| (f.name(), f))
            .collect::<BTreeMap<_, _>>();
            for name in PLUGINS.keys() {
                let schema = plugin_schema(name, profile, &folder).unwrap();
                let record = field(schema, "config").unwrap();
                let config = populate(Some(&example(name)), record);
                let factory = &factories[name.as_str()];
                if let Err(errors) = factory.build(&config, PluginScope::default()) {
                    failures.push(format!("{profile:?} {name} {errors:?}"));
                }
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }
}
