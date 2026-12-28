use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value};

use crate::jwt::{self, JwtAlgorithm, JwtSecret};
use crate::parse::field_path;
use crate::{
    Acl, BasicAuthCredential, Config, ConfigErrors, Consumer, HmacAuthCredential,
    KeyAuthCredential, NetworkSpec, Plugin, Protocol, Route, RouterFlavor, Service, Uuid,
};

mod keys;
mod tls;
mod upstream;
mod values;

pub use upstream::target_address;
use values::{
    parse_url, protocol, route_path, valid_host, valid_name, valid_service_path, valid_tag,
};

const NAMESPACE: Uuid = Uuid::from_u128(0xfd02801f_0957_4a15_a55a_c8d9606f30b5);
const TIMEOUT_MAX: i64 = i32::MAX as i64 - 1;
const HTTP_PROTOCOLS: [Protocol; 2] = [Protocol::Http, Protocol::Https];
const PLUGIN_PROTOCOLS: [Protocol; 4] = [
    Protocol::Grpc,
    Protocol::Grpcs,
    Protocol::Http,
    Protocol::Https,
];

/// Kong's host typedef without an embedded port.
pub fn valid_plugin_host(host: &str) -> bool {
    valid_host(host, false)
}

pub(super) fn normalize(
    value: Value,
    errors: &mut ConfigErrors,
    flavor: RouterFlavor,
    protected_key_auth: bool,
) -> Config {
    let Some(mut root) = Fields::new(value, "$".to_owned(), errors) else {
        return Config::empty(true, flavor);
    };
    let legacy_paths = root.legacy_route_paths();
    let mut config = Config::empty(root.optional_boolean("_transform").unwrap_or(true), flavor);
    let services = root.children("services", None);
    let upstreams = root.children("upstreams", None);
    let targets = root.children("targets", None);
    let consumers = root.children("consumers", None);
    let mut routes = root.children("routes", None);
    let mut plugins = root.children("plugins", None);
    let mut credentials = root.children("keyauth_credentials", None);
    let mut basic_credentials = root.children("basicauth_credentials", None);
    let mut hmac_credentials = root.children("hmacauth_credentials", None);
    let mut jwt_secrets = root.children("jwt_secrets", None);
    let mut acls = root.children("acls", None);
    let certificates = root.children("certificates", None);
    let snis = root.children("snis", None);
    let vaults = root.children("vaults", None);
    let mut oauth2 = root.children("oauth2_credentials", None);
    let mut oauth2_tokens = root.children("oauth2_tokens", None);
    let mut oauth2_codes = root.children("oauth2_authorization_codes", None);
    let ca_certificates = root.children("ca_certificates", None);
    let key_sets = root.children("key_sets", None);
    let declared_keys = root.children("keys", None);
    let parameters = root.children("parameters", None);
    root.finish();

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let now_duration = now;
    let now = now.as_secs() as i64;
    tls::normalize(&mut config, certificates, snis, now, errors);
    config.env_vaults = parse_env_vaults(&mut config.admin_rows, vaults, now, errors);
    let ca_index = tls::normalize_ca(&mut config, ca_certificates, now, errors);
    keys::normalize(&mut config, key_sets, declared_keys, now, errors);
    config.cluster_id = parse_cluster_id(parameters, now, errors);
    let certificate_index = Index {
        ids: config.certificates.iter().map(|cert| cert.id).collect(),
        ..Index::default()
    };
    upstream::normalize(
        &mut config,
        upstreams,
        targets,
        now_duration,
        errors,
        &certificate_index,
    );
    let mut service_index = Index::default();
    let mut route_index = Index::default();
    let mut consumer_index = Index::default();
    let mut plugin_index = Index::default();
    let mut credential_index = Index::default();
    let mut custom_ids = HashSet::new();
    let mut plugin_scopes = HashSet::new();
    let mut keys = HashSet::new();

    for entry in services {
        let Some(mut fields) = Fields::new(entry.value, entry.path, errors) else {
            continue;
        };
        let service = parse_service(&mut fields, now, &certificate_index, &ca_index);
        service_index.insert(&mut fields, service.id, "name", service.name.as_deref());
        let parent = Some(("service", service.id));
        routes.extend(fields.children("routes", parent));
        plugins.extend(fields.children("plugins", parent));
        oauth2_tokens.extend(fields.children("oauth2_tokens", parent));
        oauth2_codes.extend(fields.children("oauth2_authorization_codes", parent));
        config.services.push(service);
        fields.finish();
    }

    for entry in consumers {
        let Some(mut fields) = Fields::new(entry.value, entry.path, errors) else {
            continue;
        };
        let username = fields.string("username");
        let custom_id = fields.string("custom_id");
        if username.is_none() && custom_id.is_none() {
            fields.error("", "must set username or custom_id");
        }
        let id = fields.id("consumers", username.as_deref());
        consumer_index.insert(&mut fields, id, "username", username.as_deref());
        if let Some(custom_id) = &custom_id
            && !custom_ids.insert(custom_id.clone())
        {
            fields.error("custom_id", "duplicate consumer custom_id");
        }
        let parent = Some(("consumer", id));
        credentials.extend(fields.children("keyauth_credentials", parent));
        basic_credentials.extend(fields.children("basicauth_credentials", parent));
        hmac_credentials.extend(fields.children("hmacauth_credentials", parent));
        jwt_secrets.extend(fields.children("jwt_secrets", parent));
        acls.extend(fields.children("acls", parent));
        plugins.extend(fields.children("plugins", parent));
        oauth2.extend(fields.children("oauth2_credentials", parent));
        config.consumers.push(Consumer {
            id,
            username,
            custom_id,
            tags: fields.tags(),
            created_at: fields.created_at(now),
            updated_at: fields.updated_at(now),
        });
        fields.finish();
    }

    for entry in routes {
        let Some(mut fields) = Fields::new(entry.value, entry.path, errors) else {
            continue;
        };
        let service = fields.reference("service", &service_index, entry.parent);
        let empty_fields: Map<_, _> = [
            "paths",
            "methods",
            "snis",
            "sources",
            "destinations",
            "headers",
        ]
        .into_iter()
        .filter_map(|name| {
            let value = fields.values.get(name)?;
            (value.as_array().is_some_and(Vec::is_empty)
                || value.as_object().is_some_and(Map::is_empty))
            .then(|| {
                (
                    name.to_owned(),
                    if name == "headers" {
                        serde_json::json!({})
                    } else {
                        serde_json::json!([])
                    },
                )
            })
        })
        .collect();
        let route = parse_route(&mut fields, now, service, flavor, legacy_paths);
        if !empty_fields.is_empty() {
            config
                .admin_rows
                .entry("routes")
                .or_default()
                .push(serde_json::json!({
                    "id": route.id, "empty_fields": empty_fields,
                }));
        }
        route_index.insert(&mut fields, route.id, "name", route.name.as_deref());
        plugins.extend(fields.children("plugins", Some(("route", route.id))));
        config.routes.push(route);
        fields.finish();
    }

    for entry in plugins {
        let Some(mut fields) = Fields::new(entry.value, entry.path, errors) else {
            continue;
        };
        let name = fields.required_string("name").unwrap_or_default();
        let instance_name = fields.name("instance_name");
        let explicit_id = fields.values.contains_key("id");
        let seed = plugin_seed(&fields.values, &name, entry.parent);
        let id = fields.id("plugins", Some(&seed));
        let route = fields.reference("route", &route_index, entry.parent);
        let service = fields.reference("service", &service_index, entry.parent);
        let consumer = fields.reference("consumer", &consumer_index, entry.parent);
        plugin_index.insert(&mut fields, id, "instance_name", instance_name.as_deref());
        if !plugin_scopes.insert((name.clone(), route, service, consumer)) {
            fields.error("name", "duplicate plugin in this scope");
        }
        let defaults = if name == "ip-restriction" {
            &[
                Protocol::Http,
                Protocol::Https,
                Protocol::Tcp,
                Protocol::Tls,
                Protocol::Grpc,
                Protocol::Grpcs,
            ][..]
        } else {
            &PLUGIN_PROTOCOLS
        };
        let http_only = matches!(
            name.as_str(),
            "acme"
                | "acl"
                | "basic-auth"
                | "jwt"
                | "ldap-auth"
                | "hmac-auth"
                | "standard-webhooks"
                | "response-transformer"
                | "request-size-limiting"
                | "redirect"
                | "bot-detection"
                | "response-ratelimiting"
                | "key-auth"
                | "rate-limiting"
                | "request-termination"
                | "opentelemetry"
                | "kyorux-oidc"
                | "correlation-id"
                | "cors"
                | "aws-lambda"
                | "oauth2"
                | "ai-proxy"
                | "ai-response-transformer"
                | "ai-request-transformer"
                | "ai-prompt-template"
                | "ai-prompt-guard"
                | "ai-prompt-decorator"
        );
        let protocols = if http_only {
            fields.protocols(
                defaults,
                |value| protocol(value).filter(|p| PLUGIN_PROTOCOLS.contains(p)),
                "expected one of: grpc, grpcs, http, https",
            )
        } else {
            fields.protocols(
                defaults,
                protocol,
                "expected one of: grpc, grpcs, http, https, tcp, tls, tls_passthrough, udp",
            )
        };
        let mut plugin_config = fields
            .values
            .remove("config")
            .unwrap_or_else(|| Value::Object(Map::new()));
        if name == "oauth2"
            && let Some(record) = plugin_config.as_object_mut()
            && !record.contains_key("provision_key")
        {
            match jwt::random_string() {
                Ok(key) => {
                    record.insert("provision_key".into(), Value::String(key));
                }
                Err(_) => fields.error("config.provision_key", "cannot generate a random value"),
            }
        }
        oauth2_codes.extend(fields.children("oauth2_authorization_codes", Some(("plugin", id))));
        config.plugins.push(Plugin {
            explicit_id,
            declarative_path: fields.path.clone(),
            id,
            name,
            instance_name,
            route,
            service,
            consumer,
            config: plugin_config,
            protocols,
            enabled: fields.boolean("enabled", true),
            tags: fields.tags(),
            created_at: fields.created_at(now),
            updated_at: fields.updated_at(now),
        });
        fields.finish();
    }

    for entry in credentials {
        let Some(mut fields) = Fields::new(entry.value, entry.path, errors) else {
            continue;
        };
        // Kong seeds the UUID with build_cache_key: "<entity>:<ws_id>:<key>".
        let seed = fields
            .values
            .get("key")
            .and_then(Value::as_str)
            .map(|key| format!("keyauth_credentials:*:{key}"));
        let id = fields.id("keyauth_credentials", seed.as_deref());
        credential_index.insert(&mut fields, id, "key", None);
        let consumer = fields.reference("consumer", &consumer_index, entry.parent);
        if consumer.is_none() {
            fields.error("consumer", "a consumer reference is required");
        }
        if fields.values.get("key").is_some_and(Value::is_null) {
            fields.error("key", "expected a non-empty string or an omitted field");
        }
        let key = fields
            .string("key")
            .unwrap_or_else(|| Uuid::new_v4().simple().to_string());
        if key.starts_with("$kyorux-enc$v1$")
            || !protected_key_auth
                && (key.starts_with("$kyorux-det$v1$") || key.starts_with("$kyorux-bi$v1$"))
        {
            fields.error("key", "encrypted credentials are unsupported");
        }
        if !keys.insert(key.clone()) {
            fields.error("key", "duplicate credential key");
        }
        let expires_at = fields.take("ttl").and_then(|ttl| match ttl {
            Value::Number(number) => Some(number),
            _ => {
                fields.error("ttl", "expected a Unix expiration timestamp");
                None
            }
        });
        config.keyauth_credentials.push(KeyAuthCredential {
            id,
            consumer: consumer.unwrap_or_default(),
            key,
            expires_at,
            tags: fields.tags(),
            created_at: fields.created_at(now),
        });
        fields.finish();
    }

    let mut hmac_index = Index::default();
    for entry in hmac_credentials {
        let Some(mut fields) = Fields::new(entry.value, entry.path, errors) else {
            continue;
        };
        let username = fields.required_string("username");
        let seed = username
            .as_ref()
            .map(|username| format!("hmacauth_credentials:*:{username}"));
        let id = fields.id("hmacauth_credentials", seed.as_deref());
        hmac_index.insert(&mut fields, id, "username", username.as_deref());
        let consumer = fields.reference("consumer", &consumer_index, entry.parent);
        if consumer.is_none() {
            fields.error("consumer", "a consumer reference is required");
        }
        fields.reject_null("secret");
        let secret = auto_string(&mut fields, "secret");
        let tags = fields.tags();
        let created_at = fields.created_at(now);
        if let (Some(consumer), Some(username), Some(secret)) = (consumer, username, secret) {
            config.hmacauth_credentials.push(HmacAuthCredential {
                id,
                consumer,
                username,
                secret,
                tags,
                created_at,
            });
        }
        fields.finish();
    }

    let mut basic_index = Index::default();
    for entry in basic_credentials {
        let Some(mut fields) = Fields::new(entry.value, entry.path, errors) else {
            continue;
        };
        let username = fields.required_string("username");
        let seed = username
            .as_ref()
            .map(|username| format!("basicauth_credentials:*:{username}"));
        let id = fields.id("basicauth_credentials", seed.as_deref());
        basic_index.insert(&mut fields, id, "username", username.as_deref());
        let consumer = fields.reference("consumer", &consumer_index, entry.parent);
        if consumer.is_none() {
            fields.error("consumer", "a consumer reference is required");
        }
        let password_hash = fields.required_string("password").and_then(|password| {
            if config.transform {
                return consumer.map(|id| {
                    BasicAuthCredential::hash_password(&id.to_string(), password.as_bytes())
                });
            }
            if password.len() == 40
                && password
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                Some(password)
            } else {
                fields.error(
                    "password",
                    "expected a lowercase SHA-1 digest when _transform is false",
                );
                None
            }
        });
        let tags = fields.tags();
        let created_at = fields.created_at(now);
        if let (Some(consumer), Some(username), Some(password_hash)) =
            (consumer, username, password_hash)
        {
            config.basicauth_credentials.push(BasicAuthCredential {
                id,
                consumer,
                username,
                password_hash,
                tags,
                created_at,
            });
        }
        fields.finish();
    }

    let mut jwt_index = Index::default();
    for entry in jwt_secrets {
        let Some(mut fields) = Fields::new(entry.value, entry.path, errors) else {
            continue;
        };
        // build_cache_key skips v5 generation for auto fields, even with an explicit key.
        let id = if fields.values.contains_key("id") {
            fields.id("jwt_secrets", None)
        } else {
            Uuid::new_v4()
        };
        let key = auto_string(&mut fields, "key");
        jwt_index.insert(&mut fields, id, "key", key.as_deref());
        let consumer = fields.reference("consumer", &consumer_index, entry.parent);
        if consumer.is_none() {
            fields.error("consumer", "a consumer reference is required");
        }
        let secret = auto_string(&mut fields, "secret");
        let rsa_public_key = fields.string("rsa_public_key");
        let algorithm = fields.string("algorithm").unwrap_or_else(|| "HS256".into());
        match JwtAlgorithm::parse(&algorithm) {
            None => fields.error("algorithm", "unsupported JWT algorithm"),
            Some(JwtAlgorithm::Hmac(_)) => {}
            Some(algorithm) => match &rsa_public_key {
                Some(key) => {
                    if let Err(message) = algorithm.public_key(key) {
                        fields.error("rsa_public_key", message);
                    }
                }
                None => fields.error("rsa_public_key", "required for asymmetric JWT algorithms"),
            },
        }
        let tags = fields.tags();
        let created_at = fields.created_at(now);
        if let Some(consumer) = consumer {
            config.jwt_secrets.push(JwtSecret {
                id,
                consumer,
                key,
                secret,
                rsa_public_key,
                algorithm,
                tags,
                created_at,
            });
        }
        fields.finish();
    }

    let mut acl_index = Index::default();
    let mut memberships = HashSet::new();
    for entry in acls {
        let Some(mut fields) = Fields::new(entry.value, entry.path, errors) else {
            continue;
        };
        let group = fields.required_string("group");
        // Kong hashes the raw reference, uses the parent ID for implicit
        // nesting, and omits the consumer slot for an object reference.
        let seed = group
            .as_deref()
            .map(|group| match fields.values.get("consumer") {
                Some(Value::String(reference)) => format!("acls:*:{reference}:{group}"),
                None if let Some((_, id)) = entry.parent => format!("acls:*:{id}:{group}"),
                _ => format!("acls:*:{group}"),
            });
        let id = fields.id("acls", seed.as_deref());
        acl_index.insert(&mut fields, id, "group", None);
        let consumer = fields.reference("consumer", &consumer_index, entry.parent);
        if consumer.is_none() {
            fields.error("consumer", "a consumer reference is required");
        }
        let tags = fields.tags();
        let created_at = fields.created_at(now);
        if let (Some(consumer), Some(group)) = (consumer, group) {
            if !memberships.insert((consumer, group.clone())) {
                fields.error("group", "duplicate ACL group for this consumer");
            }
            config.acls.push(Acl {
                id,
                consumer,
                group,
                tags,
                created_at,
            });
        }
        fields.finish();
    }

    let mut oauth2_index = Index::default();
    for entry in oauth2 {
        let Some(mut fields) = Fields::new(entry.value, entry.path, errors) else {
            continue;
        };
        let id = fields.id("oauth2_credentials", None);
        let consumer = fields.reference("consumer", &consumer_index, entry.parent);
        if consumer.is_none() {
            fields.error("consumer", "a consumer reference is required");
        }
        let name = fields.required_string("name");
        let client_id = auto_string(&mut fields, "client_id");
        oauth2_index.insert(&mut fields, id, "client_id", client_id.as_deref());
        let mut client_secret = auto_string(&mut fields, "client_secret");
        let hash_secret = fields.boolean("hash_secret", false);
        if hash_secret
            && config.transform
            && let Some(secret) = client_secret.as_deref()
        {
            match hash_oauth2_secret(secret) {
                Ok(hash) => client_secret = Some(hash),
                Err(_) => fields.error("client_secret", "could not hash the OAuth2 secret"),
            }
        }
        let client_type = fields
            .string("client_type")
            .unwrap_or_else(|| "confidential".into());
        if !matches!(client_type.as_str(), "public" | "confidential") {
            fields.error("client_type", "expected one of: confidential, public");
        }
        let redirects_path = field_path(&fields.path, "redirect_uris");
        let redirects = fields.list("redirect_uris").map(|list| {
            list.into_iter()
                .enumerate()
                .filter_map(|(index, value)| {
                    let result = match value {
                        Value::String(uri) if !uri.is_empty() => {
                            oauth2_redirect_parts(&uri).map(|_| ()).map(|()| uri)
                        }
                        Value::String(_) => Err("length must be at least 1".into()),
                        _ => Err("expected a string".into()),
                    };
                    result
                        .map_err(|message| {
                            fields
                                .errors
                                .push(format!("{redirects_path}[{index}]"), message);
                        })
                        .ok()
                })
                .collect::<Vec<_>>()
        });
        let parent = Some(("credential", id));
        oauth2_tokens.extend(fields.children("oauth2_tokens", parent));
        oauth2_codes.extend(fields.children("oauth2_authorization_codes", parent));
        config.admin_rows.entry("oauth2_credentials").or_default().push(serde_json::json!({
            "id": id, "consumer": consumer.map(|id| serde_json::json!({"id": id})), "name": name,
            "client_id": client_id, "client_secret": client_secret, "client_type": client_type,
            "hash_secret": hash_secret, "redirect_uris": redirects,
            "created_at": fields.created_at(now), "tags": fields.tags(),
        }));
        fields.finish();
    }

    for (name, entries) in [
        ("oauth2_tokens", oauth2_tokens),
        ("oauth2_authorization_codes", oauth2_codes),
    ] {
        let mut index = Index::default();
        let mut refresh_tokens = HashSet::new();
        for entry in entries {
            let Some(mut fields) = Fields::new(entry.value, entry.path, errors) else {
                continue;
            };
            let id = fields.id(name, None);
            let service = fields.reference("service", &service_index, entry.parent);
            let credential = fields.reference("credential", &oauth2_index, entry.parent);
            if credential.is_none() {
                fields.error("credential", "a credential reference is required");
            }
            let mut row = serde_json::json!({
                "id": id, "created_at": fields.created_at(now),
                "service": service.map(|id| serde_json::json!({"id": id})),
                "credential": credential.map(|id| serde_json::json!({"id": id})),
                "authenticated_userid": fields.string("authenticated_userid"),
                "scope": fields.string("scope"),
                "ttl": fields.optional_integer("ttl", 0, i64::MAX),
            });
            if name == "oauth2_tokens" {
                let access = auto_string(&mut fields, "access_token");
                index.insert(&mut fields, id, "access_token", access.as_deref());
                let refresh = fields.string("refresh_token");
                if let Some(value) = &refresh
                    && !refresh_tokens.insert(value.clone())
                {
                    fields.error("refresh_token", "duplicate refresh_token");
                }
                let kind = fields
                    .string("token_type")
                    .unwrap_or_else(|| "bearer".into());
                if kind != "bearer" {
                    fields.error("token_type", "expected one of: bearer");
                }
                if fields.values.get("expires_in").is_none_or(Value::is_null) {
                    fields.error("expires_in", "required field missing");
                }
                let expires = fields.optional_integer("expires_in", i64::MIN, i64::MAX);
                row["access_token"] = serde_json::json!(access);
                row["refresh_token"] = serde_json::json!(refresh);
                row["token_type"] = serde_json::json!(kind);
                row["expires_in"] = serde_json::json!(expires);
            } else {
                let code = auto_string(&mut fields, "code");
                index.insert(&mut fields, id, "code", code.as_deref());
                let method = fields.string("challenge_method");
                if method.as_deref().is_some_and(|method| method != "S256") {
                    fields.error("challenge_method", "expected one of: S256");
                }
                let plugin = fields.reference("plugin", &plugin_index, entry.parent);
                row["code"] = serde_json::json!(code);
                row["challenge"] = serde_json::json!(fields.string("challenge"));
                row["challenge_method"] = serde_json::json!(method);
                row["plugin"] = serde_json::json!(plugin.map(|id| serde_json::json!({"id": id})));
            }
            config.admin_rows.entry(name).or_default().push(row);
            fields.finish();
        }
    }

    config
}

/// Split a registered redirect at LuaSocket's authority boundary.
pub fn oauth2_redirect_parts(uri: &str) -> Result<(&str, &str), String> {
    let (base, fragment) = uri
        .split_once('#')
        .map_or((uri, None), |(base, f)| (base, Some(f)));
    let invalid = || format!("cannot parse '{uri}'");
    let (scheme, rest) = base.split_once("://").ok_or_else(invalid)?;
    if !scheme
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        || !scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
    {
        return Err(invalid());
    }
    let (suffix, authority) = rest
        .find('/')
        .map_or(("", rest), |end| (&rest[end..], &rest[..end]));
    let host_port = authority
        .split_once('@')
        .map_or(authority, |(_, host)| host);
    let host = host_port
        .rsplit_once(':')
        .filter(|(_, port)| !port.contains(']'))
        .map_or(host_port, |(host, _)| host);
    if host.is_empty() {
        return Err(invalid());
    }
    if fragment.is_some() {
        return Err(format!("fragment not allowed in '{uri}'"));
    }
    Ok((&base[..base.len() - suffix.len()], suffix))
}

pub fn hash_oauth2_secret(secret: &str) -> Result<String, openssl::error::ErrorStack> {
    use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    use openssl::{hash::MessageDigest, pkcs5, rand::rand_bytes};

    let mut salt = [0; 16];
    let mut hash = [0; 32];
    rand_bytes(&mut salt)?;
    pkcs5::pbkdf2_hmac(
        secret.as_bytes(),
        &salt,
        10_000,
        MessageDigest::sha512(),
        &mut hash,
    )?;
    Ok(format!(
        "$pbkdf2-sha512$i=10000,l=32${}${}",
        STANDARD_NO_PAD.encode(salt),
        STANDARD_NO_PAD.encode(hash)
    ))
}

fn auto_string(fields: &mut Fields<'_>, name: &str) -> Option<String> {
    if fields.values.contains_key(name) {
        fields.string(name)
    } else {
        jwt::random_string()
            .map_err(|_| fields.error(name, "cannot generate a random value"))
            .ok()
    }
}

fn parse_service(
    fields: &mut Fields<'_>,
    now: i64,
    certificates: &Index,
    ca_index: &Index,
) -> Service {
    let name = fields.name("name");
    let id = fields.id("services", name.as_deref());
    let url = fields.string("url");
    let url = url.as_deref().and_then(|value| match parse_url(value) {
        Ok(parts) => Some(parts),
        Err(message) => {
            fields.error("url", message);
            None
        }
    });

    let (protocol, host, port, path) = if let Some(url) = url {
        for field in ["protocol", "host", "port", "path"] {
            fields.values.remove(field);
        }
        (url.protocol, url.host, url.port, url.path)
    } else {
        fields.reject_null("protocol");
        fields.reject_null("port");
        let protocol = fields.string("protocol").map_or(Protocol::Http, |value| {
            protocol(&value).unwrap_or_else(|| {
                fields.error("protocol", "unknown or unsupported protocol");
                Protocol::Http
            })
        });
        let host = fields.required_string("host").unwrap_or_default();
        if !host.is_empty() && !valid_host(&host, false) {
            fields.error("host", "expected a hostname or IP address without a port");
        }
        let port = fields.integer("port", 80, 0, 65535) as u16;
        let path = fields.string("path");
        if path
            .as_deref()
            .is_some_and(|path| !valid_service_path(path))
        {
            fields.error("path", "expected an RFC 3986 path without empty segments");
        }
        (protocol, host, port, path)
    };
    let grpc = matches!(protocol, Protocol::Grpc | Protocol::Grpcs);
    if path.is_some() && (grpc || matches!(protocol, Protocol::Tcp | Protocol::Tls | Protocol::Udp))
    {
        fields.error("path", "value must be null");
        if protocol.is_stream() {
            fields.error(
                "",
                "failed conditional validation given value of field 'protocol'",
            );
        }
    }
    let tls_verify = fields.optional_boolean("tls_verify");
    let tls_verify_depth = fields
        .optional_integer("tls_verify_depth", 0, 64)
        .map(|depth| depth as u8);
    let client_certificate = fields.reference("client_certificate", certificates, None);
    let ca_certificates = fields.list("ca_certificates").map(|list| {
        list.into_iter()
            .enumerate()
            .filter_map(|(i, value)| {
                let path = format!("{}[{i}]", field_path(&fields.path, "ca_certificates"));
                if let Some(value) = value.as_str() {
                    lookup_id(value, &path, &ca_index.ids, fields.errors)
                } else {
                    fields.errors.push(path, "expected a hyphenated UUID");
                    None
                }
            })
            .collect()
    });
    if !matches!(protocol, Protocol::Https | Protocol::Tls | Protocol::Grpcs) {
        for (field, present) in [
            ("tls_verify", tls_verify.is_some()),
            ("tls_verify_depth", tls_verify_depth.is_some()),
            ("client_certificate", client_certificate.is_some()),
            ("ca_certificates", ca_certificates.is_some()),
        ] {
            if present {
                if protocol.is_stream() {
                    fields.error(field, "value must be null");
                    fields.error(
                        "",
                        "failed conditional validation given value of field 'protocol'",
                    );
                } else if grpc {
                    fields.error(field, "value must be null");
                } else {
                    fields.error(field, "must be null for HTTP services");
                }
            }
        }
    }

    Service {
        id,
        name,
        protocol,
        host,
        port,
        path,
        retries: fields.integer("retries", 5, 0, 32767) as u16,
        connect_timeout: fields.integer("connect_timeout", 60000, 1, TIMEOUT_MAX) as u32,
        write_timeout: fields.integer("write_timeout", 60000, 1, TIMEOUT_MAX) as u32,
        read_timeout: fields.integer("read_timeout", 60000, 1, TIMEOUT_MAX) as u32,
        client_certificate,
        ca_certificates,
        tls_verify,
        tls_verify_depth,
        enabled: fields.boolean("enabled", true),
        tags: fields.tags(),
        created_at: fields.created_at(now),
        updated_at: fields.updated_at(now),
    }
}

fn parse_route(
    fields: &mut Fields<'_>,
    now: i64,
    service: Option<Uuid>,
    flavor: RouterFlavor,
    legacy_paths: bool,
) -> Route {
    let validation_start = fields.errors.0.len();
    let name = fields.name("name");
    let id = fields.id("routes", name.as_deref());
    let stream = fields
        .values
        .get("protocols")
        .and_then(Value::as_array)
        .is_some_and(|items| {
            items.iter().any(|value| {
                value
                    .as_str()
                    .and_then(protocol)
                    .is_some_and(Protocol::is_stream)
            })
        });
    let protocols = if stream {
        fields.protocols(
            &HTTP_PROTOCOLS,
            protocol,
            "expected one of: grpc, grpcs, http, https, tcp, tls, tls_passthrough, udp",
        )
    } else {
        fields.protocols(&HTTP_PROTOCOLS, protocol, "unknown or unsupported protocol")
    };
    let passthrough = protocols.contains(&Protocol::TlsPassthrough);
    let grpc = protocols
        .iter()
        .any(|p| matches!(p, Protocol::Grpc | Protocol::Grpcs));
    if stream || grpc {
        let mut groups = Vec::new();
        for p in &protocols {
            let group = match p {
                Protocol::TlsPassthrough => "('tls_passthrough')",
                Protocol::Tcp | Protocol::Tls | Protocol::Udp => "('tcp', 'tls', 'udp')",
                Protocol::Http | Protocol::Https => "('http', 'https')",
                Protocol::Grpc | Protocol::Grpcs => "('grpc', 'grpcs')",
            };
            if !groups.contains(&group) {
                groups.push(group);
            }
        }
        if groups.len() > 1 {
            fields.error(
                "protocols",
                &format!("these sets are mutually exclusive: {}", groups.join(", ")),
            );
        }
    }
    if stream {
        for field in ["methods", "hosts", "paths", "headers"] {
            if fields.take(field).is_some() {
                fields.error(field, &format!("cannot set '{field}' when 'protocols' is 'tcp', 'tls', 'tls_passthrough' or 'udp'"));
            }
        }
    }
    if protocols.is_empty() {
        fields.error("protocols", "length must be at least 1");
    }
    fields.reject_null("https_redirect_status_code");
    let redirect = fields.integer("https_redirect_status_code", 426, 0, 65535) as u16;
    if !matches!(redirect, 426 | 301 | 302 | 307 | 308) {
        fields.error(
            "https_redirect_status_code",
            "expected 426, 301, 302, 307 or 308",
        );
    }
    let traditional = flavor == RouterFlavor::Traditional;
    let expressions = flavor == RouterFlavor::Expressions;
    let path_handling = fields
        .string("path_handling")
        .unwrap_or_else(|| "v0".into());
    if !matches!(path_handling.as_str(), "v0" | "v1") {
        fields.error("path_handling", "expected one of: v0, v1");
    }
    let has_snis = fields
        .values
        .get("snis")
        .is_some_and(|value| value.as_array().is_some_and(|values| !values.is_empty()));
    let snis = if stream {
        fields.stream_snis(traditional)
    } else {
        fields.set("snis", "expected a valid SNI", |value| {
            (!traditional || !value.contains('*')) && tls::validate_name(value).is_ok()
        })
    };
    if has_snis
        && !protocols.contains(&Protocol::Tls)
        && !passthrough
        && !protocols.contains(&Protocol::Https)
        && !protocols.contains(&Protocol::Grpcs)
    {
        if stream {
            fields.error("snis", "length must be 0");
            fields.error("", "'snis' can only be set when 'protocols' is 'grpcs', 'https', 'tls' or 'tls_passthrough'");
        } else if !snis.is_empty() {
            fields.error("snis", "'snis' can only be set when 'protocols' is 'grpcs', 'https', 'tls' or 'tls_passthrough'");
        }
    }
    let mut networks = |name| {
        if expressions || stream {
            fields.route_networks(name, stream)
        } else {
            fields.unsupported(name);
            Vec::new()
        }
    };
    let sources = networks("sources");
    let destinations = networks("destinations");
    let (expression, priority) = if expressions {
        fields.reject_null("priority");
        (
            fields.string("expression"),
            fields.integer("priority", 0, 0, kyorux_router::MAX_EXPRESSION_PRIORITY),
        )
    } else {
        (None, 0)
    };
    let methods = fields.set("methods", "expected an uppercase HTTP method", |value| {
        value.bytes().all(|byte| byte.is_ascii_uppercase())
    });
    // Kong distinguishes `hosts: []` from no hosts (router priority bit).
    let hosts_set = fields.values.get("hosts").is_some_and(|v| !v.is_null());
    let hosts = fields.strings(
        "hosts",
        "expected a valid host with at most one edge wildcard label",
        values::valid_route_host,
    );
    let has_traditional_paths = traditional
        && fields
            .values
            .get("paths")
            .and_then(Value::as_array)
            .is_some_and(|paths| !paths.is_empty());
    let paths = fields.route_paths(legacy_paths, traditional);
    let headers = fields.headers(traditional);
    let regex_priority = fields.integer("regex_priority", 0, i64::MIN, i64::MAX);
    let has_conditions = !methods.is_empty()
        || !hosts.is_empty()
        || !paths.is_empty()
        || has_traditional_paths
        || !headers.is_empty()
        || has_snis
        || !sources.is_empty()
        || !destinations.is_empty();
    if let Some(expression) = &expression {
        let validation = if stream {
            kyorux_router::validate_stream_expression(expression)
        } else {
            kyorux_router::validate_expression(expression)
        };
        if let Err(error) = validation {
            fields.error(if stream { "" } else { "expression" }, &error);
        }
        if has_conditions {
            if stream {
                fields.error("", "Router Expression failed validation: cannot set 'expression' with 'methods', 'hosts', 'paths', 'headers', 'snis', 'sources' or 'destinations' simultaneously");
            } else {
                fields.error("expression", "cannot be combined with methods, hosts, paths, headers, snis, sources or destinations");
            }
        }
        if regex_priority != 0 {
            if stream {
                fields.error("", "Router Expression failed validation: cannot set 'regex_priority' with 'expression' simultaneously");
            } else {
                fields.error("regex_priority", "cannot be set with expression");
            }
        }
    } else {
        if passthrough && !has_snis {
            fields.error("", "must set snis when 'protocols' is 'tls_passthrough'");
        } else if stream && !has_conditions && fields.errors.0.len() == validation_start {
            let options = if expressions {
                "'sources', 'destinations', 'snis', 'expression'"
            } else {
                "'sources', 'destinations', 'snis'"
            };
            fields.error(
                "",
                &format!("must set one of {options} when 'protocols' is 'tcp', 'tls' or 'udp'"),
            );
        } else if !has_conditions && fields.errors.0.len() == validation_start {
            fields.error("", "HTTP routes must set at least one route matching field");
        }
        if priority != 0 {
            if stream && has_conditions {
                fields.error("", "Router Expression failed validation: cannot set 'priority' with 'methods', 'hosts', 'paths', 'headers', 'snis', 'sources' or 'destinations' simultaneously");
            } else if !stream {
                fields.error("priority", "requires expression");
            }
        }
    }

    Route {
        id,
        name,
        service,
        protocols,
        https_redirect_status_code: redirect,
        strip_path: fields.boolean("strip_path", true),
        preserve_host: fields.boolean("preserve_host", false),
        request_buffering: fields.boolean("request_buffering", true),
        response_buffering: fields.boolean("response_buffering", true),
        methods,
        hosts: hosts_set.then_some(hosts),
        paths,
        headers,
        regex_priority,
        path_handling,
        expression,
        priority,
        snis,
        sources,
        destinations,
        tags: fields.tags(),
        created_at: fields.created_at(now),
        updated_at: fields.updated_at(now),
    }
}

type Parent = Option<(&'static str, Uuid)>;

fn parse_cluster_id(parameters: Vec<Entry>, now: i64, errors: &mut ConfigErrors) -> Option<String> {
    let mut cluster_id = None;
    for entry in parameters {
        let Some(mut fields) = Fields::new(entry.value, entry.path, errors) else {
            continue;
        };
        let key = fields.required_string("key");
        let value = fields.required_string("value");
        fields.created_at(now);
        match key.as_deref() {
            Some("cluster_id") if cluster_id.is_none() => cluster_id = value,
            Some("cluster_id") => fields.error("key", "duplicate parameter key"),
            Some(key) => fields.error("key", &format!("unsupported parameter {key:?}")),
            None => {}
        }
        fields.finish();
    }
    cluster_id
}

fn parse_env_vaults(
    rows: &mut BTreeMap<&'static str, Vec<Value>>,
    vaults: Vec<Entry>,
    now: i64,
    errors: &mut ConfigErrors,
) -> BTreeMap<String, Option<String>> {
    let mut aliases = BTreeMap::new();
    let mut index = Index::default();
    for entry in vaults {
        let Some(mut fields) = Fields::new(entry.value, entry.path, errors) else {
            continue;
        };
        let alias = fields.required_string("prefix");
        if let Some(alias) = &alias {
            let bytes = alias.as_bytes();
            if alias == "env" {
                fields.error("prefix", "env is reserved for the built-in vault");
            } else if bytes.len() < 2
                || !bytes[0].is_ascii_lowercase()
                || !bytes.last().is_some_and(u8::is_ascii_alphanumeric)
                || !bytes
                    .iter()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
            {
                fields.error("prefix", "expected a lowercase vault alias");
            }
        }
        let id = fields.id("vaults", alias.as_deref());
        index.insert(&mut fields, id, "prefix", alias.as_deref());
        if let Some(name) = fields.required_string("name")
            && name != "env"
        {
            fields.error("name", &format!("unsupported vault backend '{name}'"));
        }
        let prefix = fields.take("config").and_then(|value| {
            let path = field_path(&fields.path, "config");
            let mut config = Fields::new(value, path, fields.errors)?;
            let prefix = config.string("prefix");
            if let Some(prefix) = &prefix
                && !values::valid_env_prefix(prefix)
            {
                config.error("prefix", "invalid env vault prefix");
            }
            config.finish();
            prefix
        });
        rows.entry("vaults").or_default().push(serde_json::json!({
            "id": id, "name": "env", "prefix": alias, "config": {"prefix": prefix},
            "description": fields.string("description"), "tags": fields.tags(),
            "created_at": fields.created_at(now), "updated_at": fields.updated_at(now),
        }));
        fields.finish();
        if let Some(alias) = alias {
            aliases.insert(alias, prefix);
        }
    }
    aliases
}

struct Entry {
    path: String,
    value: Value,
    parent: Parent,
}

#[derive(Default)]
struct Index {
    ids: HashSet<Uuid>,
    names: HashMap<String, Uuid>,
}

impl Index {
    fn insert(&mut self, fields: &mut Fields<'_>, id: Uuid, field: &str, name: Option<&str>) {
        if !self.ids.insert(id) {
            fields.error("id", "duplicate ID");
        }
        if let Some(name) = name
            && self.names.insert(name.to_owned(), id).is_some()
        {
            fields.error(field, "duplicate name");
        }
    }
}

struct Fields<'a> {
    values: Map<String, Value>,
    path: String,
    errors: &'a mut ConfigErrors,
}

impl<'a> Fields<'a> {
    fn new(value: Value, path: String, errors: &'a mut ConfigErrors) -> Option<Self> {
        if let Value::Object(values) = value {
            Some(Self {
                values,
                path,
                errors,
            })
        } else {
            errors.push(path, "expected an object");
            None
        }
    }

    fn error(&mut self, field: &str, message: &str) {
        let path = if field.is_empty() {
            self.path.clone()
        } else {
            field_path(&self.path, field)
        };
        self.errors.push(path, message);
    }

    fn finish(mut self) {
        self.string("_comment");
        self.list("_ignore");
        for field in self.values.keys() {
            self.errors.push(
                field_path(&self.path, field),
                "unknown or unsupported field",
            );
        }
    }

    fn take(&mut self, field: &str) -> Option<Value> {
        self.values.remove(field).filter(|value| !value.is_null())
    }

    fn unsupported(&mut self, field: &str) {
        if self.take(field).is_some() {
            self.error(field, "unsupported in milestone 1");
        }
    }

    fn reject_null(&mut self, field: &str) {
        if self.values.get(field).is_some_and(Value::is_null) {
            self.error(field, "must not be null");
        }
    }

    fn string(&mut self, field: &str) -> Option<String> {
        match self.take(field)? {
            Value::String(value) if !value.is_empty() => Some(value),
            _ => {
                self.error(field, "expected a non-empty string");
                None
            }
        }
    }

    fn required_string(&mut self, field: &str) -> Option<String> {
        if self.values.get(field).is_none_or(Value::is_null) {
            self.error(field, "required field");
        }
        self.string(field)
    }

    fn legacy_route_paths(&mut self) -> bool {
        let field = "_format_version";
        let message = match self.take(field) {
            Some(Value::String(version)) => match version.as_str() {
                "1.1" | "2.1" => return true,
                "3.0" => return false,
                _ => "expected one of: 1.1, 2.1, 3.0",
            },
            None => "required field missing",
            _ => "expected a string",
        };
        self.error(field, message);
        false
    }

    fn route_paths(&mut self, legacy: bool, traditional: bool) -> Vec<String> {
        let parent = field_path(&self.path, "paths");
        self.list("paths")
            .unwrap_or_default()
            .into_iter()
            .enumerate()
            .filter_map(
                |(index, value)| match route_path(value, legacy, traditional) {
                    Ok(path) => Some(path),
                    Err(message) => {
                        self.errors.push(format!("{parent}[{index}]"), message);
                        None
                    }
                },
            )
            .collect()
    }

    fn name(&mut self, field: &str) -> Option<String> {
        let value = self.string(field)?;
        if !valid_name(&value) {
            self.error(
                field,
                "ASCII characters must be alphanumeric, '.', '-', '_' or '~'",
            );
        }
        Some(value)
    }

    fn boolean(&mut self, field: &str, default: bool) -> bool {
        self.reject_null(field);
        self.optional_boolean(field).unwrap_or(default)
    }

    fn optional_boolean(&mut self, field: &str) -> Option<bool> {
        match self.take(field)? {
            Value::Bool(value) => Some(value),
            _ => {
                self.error(field, "expected a boolean");
                None
            }
        }
    }

    fn integer(&mut self, field: &str, default: i64, min: i64, max: i64) -> i64 {
        self.optional_integer(field, min, max).unwrap_or(default)
    }

    fn optional_integer(&mut self, field: &str, min: i64, max: i64) -> Option<i64> {
        let value = self.take(field)?;
        match values::integer(&value) {
            Some(number) if (min..=max).contains(&number) => Some(number),
            _ => {
                self.error(
                    field,
                    &format!("expected an integer between {min} and {max}"),
                );
                None
            }
        }
    }

    fn created_at(&mut self, now: i64) -> i64 {
        self.integer("created_at", now, 1, i64::MAX)
    }

    fn updated_at(&mut self, now: i64) -> i64 {
        self.integer("updated_at", now, 1, i64::MAX);
        now
    }

    fn id(&mut self, entity: &str, seed: Option<&str>) -> Uuid {
        self.reject_null("id");
        if let Some(value) = self.string("id") {
            if let Some(id) = values::uuid(&value) {
                return id;
            }
            self.error("id", "expected a hyphenated UUID");
        }
        let namespace = Uuid::new_v5(&NAMESPACE, entity.as_bytes());
        // shortcut: Kong uses random IDs without a usable seed. Use a distinct
        // location-based seed until the engine needs byte-for-byte export parity.
        let fallback = format!("\0{}", self.path);
        Uuid::new_v5(&namespace, seed.unwrap_or(&fallback).as_bytes())
    }

    fn reference(&mut self, field: &str, index: &Index, parent: Parent) -> Option<Uuid> {
        let inherited = parent.filter(|(key, _)| *key == field).map(|(_, id)| id);
        let Some(value) = self.take(field) else {
            return inherited;
        };
        let path = field_path(&self.path, field);
        let found = match value {
            Value::String(value) if !value.is_empty() => {
                let id = index
                    .names
                    .get(&value)
                    .copied()
                    .or_else(|| values::uuid(&value).filter(|id| index.ids.contains(id)));
                if id.is_none() {
                    self.errors
                        .push(&path, "reference does not match a declared entity");
                }
                id
            }
            Value::Object(map) => {
                for key in map.keys().filter(|key| *key != "id") {
                    self.errors
                        .push(field_path(&path, key), "unknown foreign reference field");
                }
                let id_path = field_path(&path, "id");
                if let Some(value) = map.get("id").and_then(Value::as_str) {
                    lookup_id(value, &id_path, &index.ids, self.errors)
                } else {
                    self.errors.push(id_path, "expected a hyphenated UUID");
                    None
                }
            }
            _ => {
                self.errors
                    .push(path.clone(), "expected a reference by name or UUID");
                None
            }
        };
        if let (Some(parent), Some(reference)) = (inherited, found)
            && parent != reference
        {
            self.errors
                .push(path, "reference does not match the enclosing entity");
        }
        inherited.or(found)
    }

    fn children(&mut self, field: &str, parent: Parent) -> Vec<Entry> {
        let path = field_path(&self.path, field);
        self.list(field)
            .unwrap_or_default()
            .into_iter()
            .enumerate()
            .map(|(index, value)| Entry {
                path: format!("{path}[{index}]"),
                value,
                parent,
            })
            .collect()
    }

    fn list(&mut self, field: &str) -> Option<Vec<Value>> {
        match self.take(field)? {
            Value::Array(list) => Some(list),
            Value::Object(map) if map.is_empty() => Some(Vec::new()),
            _ => {
                self.error(field, "expected an array");
                None
            }
        }
    }

    fn strings(&mut self, field: &str, message: &str, valid: impl Fn(&str) -> bool) -> Vec<String> {
        let path = field_path(&self.path, field);
        string_list(
            self.list(field).unwrap_or_default(),
            &path,
            self.errors,
            message,
            valid,
        )
    }

    fn set(&mut self, field: &str, message: &str, valid: impl Fn(&str) -> bool) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut values = self.strings(field, message, valid);
        values.retain(|value| seen.insert(value.clone()));
        values
    }

    fn tags(&mut self) -> Option<Vec<String>> {
        let path = field_path(&self.path, "tags");
        let list = self.list("tags")?;
        let mut seen = HashSet::new();
        let mut tags = string_list(
            list,
            &path,
            self.errors,
            "expected a tag without control characters, ',' or '/'",
            valid_tag,
        );
        tags.retain(|tag| seen.insert(tag.clone()));
        Some(tags)
    }

    fn protocols(
        &mut self,
        default: &[Protocol],
        parse: impl Fn(&str) -> Option<Protocol>,
        error: &str,
    ) -> Vec<Protocol> {
        self.reject_null("protocols");
        let Some(list) = self.list("protocols") else {
            return default.to_vec();
        };
        let mut seen = HashSet::new();
        list.into_iter()
            .enumerate()
            .filter_map(|(index, value)| {
                if let Some(value) = value.as_str().and_then(&parse) {
                    seen.insert(value).then_some(value)
                } else {
                    let path = field_path(&self.path, "protocols");
                    self.errors.push(format!("{path}[{index}]"), error);
                    None
                }
            })
            .collect()
    }

    fn stream_snis(&mut self, exact: bool) -> Vec<String> {
        let path = field_path(&self.path, "snis");
        let mut seen = HashSet::new();
        self.list("snis")
            .into_iter()
            .flatten()
            .enumerate()
            .filter_map(|(index, value)| {
                let error = match value.as_str() {
                    Some(name) if !(exact && name.contains('*')) => {
                        match tls::validate_name(name) {
                            Ok(()) => return seen.insert(name.to_owned()).then(|| name.to_owned()),
                            Err("expected a valid SNI hostname") => {
                                format!("invalid value: {name}")
                            }
                            Err(error) => error.to_owned(),
                        }
                    }
                    Some(name) => format!("invalid value: {name}"),
                    None => "expected a string".to_owned(),
                };
                self.errors.push(format!("{path}[{index}]"), error);
                None
            })
            .collect()
    }

    fn route_networks(&mut self, field: &str, stream: bool) -> Vec<NetworkSpec> {
        self.children(field, None)
            .into_iter()
            .filter_map(|entry| {
                let mut fields = Fields::new(entry.value, entry.path, self.errors)?;
                let ip = fields.string("ip");
                if let Some(ip) = &ip {
                    let (addr, prefix) = ip
                        .split_once('/')
                        .map_or((ip.as_str(), None), |(addr, prefix)| (addr, Some(prefix)));
                    let valid = addr.parse::<IpAddr>().is_ok_and(|addr| {
                        prefix.is_none_or(|prefix| {
                            prefix
                                .parse::<u8>()
                                .is_ok_and(|bits| bits <= if addr.is_ipv4() { 32 } else { 128 })
                        })
                    });
                    if !valid {
                        if stream {
                            fields.error("ip", &format!("invalid ip or cidr range: '{ip}'"));
                        } else {
                            fields.error("ip", "expected an IP address or CIDR");
                        }
                    }
                }
                let port_present = fields
                    .values
                    .get("port")
                    .is_some_and(|value| !value.is_null());
                let port = if stream {
                    fields.take("port").and_then(|value| {
                        let number = values::integer(&value);
                        match number {
                            Some(number) if (0..=65535).contains(&number) => Some(number as u16),
                            Some(_) => {
                                fields.error("port", "value should be between 0 and 65535");
                                None
                            }
                            None => {
                                fields.error("port", "expected an integer");
                                None
                            }
                        }
                    })
                } else {
                    fields
                        .optional_integer("port", 0, 65535)
                        .map(|port| port as u16)
                };
                let has_port = if stream { port_present } else { port.is_some() };
                if ip.is_none() && !has_port {
                    fields.error(
                        "",
                        if stream {
                            "at least one of these fields must be non-empty: 'ip', 'port'"
                        } else {
                            "requires ip or port"
                        },
                    );
                }
                fields.finish();
                Some(NetworkSpec { ip, port })
            })
            .collect()
    }

    fn headers(&mut self, traditional: bool) -> BTreeMap<String, Vec<String>> {
        let Some(headers) = self.take("headers") else {
            return BTreeMap::new();
        };
        let Value::Object(headers) = headers else {
            self.error("headers", "expected an object");
            return BTreeMap::new();
        };
        let path = field_path(&self.path, "headers");
        headers
            .into_iter()
            .filter_map(|(name, values)| {
                let path = field_path(&path, &name);
                if !values::valid_header_name(&name) {
                    self.errors
                        .push(&path, "expected a valid header name other than Host");
                }
                if let Value::Array(list) = values
                    && !list.is_empty()
                {
                    let values = string_list(
                        list,
                        &path,
                        self.errors,
                        "expected a non-empty header value or valid ~* regex",
                        |value| traditional || values::valid_header_value(value),
                    );
                    Some((name, values))
                } else {
                    self.errors.push(path, "expected a non-empty array");
                    None
                }
            })
            .collect()
    }
}

fn plugin_seed(values: &Map<String, Value>, name: &str, parent: Parent) -> String {
    let mut parts = vec!["plugins".to_owned(), "*".to_owned(), name.to_owned()];
    for field in ["route", "service", "consumer"] {
        let reference = values.get(field).and_then(|value| {
            value
                .as_str()
                .or_else(|| value.get("id").and_then(Value::as_str))
        });
        // Keep UUID objects in the same slot as string references to distinguish
        // scopes that Kong's string-only cache key would collapse.
        parts.push(reference.map_or_else(
            || {
                parent
                    .filter(|(key, _)| *key == field)
                    .map_or_else(String::new, |(_, id)| id.to_string())
            },
            str::to_owned,
        ));
    }
    parts.join(":")
}

fn lookup_id(
    value: &str,
    path: &str,
    ids: &HashSet<Uuid>,
    errors: &mut ConfigErrors,
) -> Option<Uuid> {
    match values::uuid(value) {
        Some(id) if ids.contains(&id) => Some(id),
        None => {
            errors.push(path, "expected a hyphenated UUID");
            None
        }
        _ => {
            errors.push(path, "reference does not match a declared entity");
            None
        }
    }
}

fn string_list(
    values: Vec<Value>,
    path: &str,
    errors: &mut ConfigErrors,
    message: &str,
    valid: impl Fn(&str) -> bool,
) -> Vec<String> {
    values
        .into_iter()
        .enumerate()
        .filter_map(|(index, value)| match value {
            Value::String(value) if !value.is_empty() && valid(&value) => Some(value),
            _ => {
                errors.push(format!("{path}[{index}]"), message);
                None
            }
        })
        .collect()
}
