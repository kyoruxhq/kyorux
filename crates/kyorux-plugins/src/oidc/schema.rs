//! kong/plugins/kyorux-oidc/{schema,presets}.lua at add22e447.
use super::{storage::Storage, urls};
use crate::redis_pool::{self, RedisPool};
use http::{HeaderName, StatusCode, uri::Authority};
use kyorux_pdk::{
    ConfigError, normalized_header_name,
    schema::{ConfigReader, ERR_REQUIRED, validate_header_name},
};
use kyorux_session::{Config as SessionConfig, Policy, SameSite};
use serde_json::Value;
use std::{collections::HashMap, time::Duration};

pub(super) struct Config {
    pub issuer: String,
    pub discovery_url: String,
    pub jwks_uri: Option<String>,
    pub introspection_endpoint: Option<String>,
    pub client_id: String,
    pub client_secret: String,
    pub client_auth_method: String,
    pub verify: bool,
    pub timeout: Duration,
    pub http_proxy: Option<Authority>,
    pub https_proxy: Option<Authority>,
    pub unavailable: StatusCode,
    pub bearer: bool,
    pub introspection: bool,
    pub introspect_jwts: bool,
    pub audiences: Vec<String>,
    pub audience_claim: String,
    pub allowed_algs: Vec<String>,
    pub token_types: Vec<String>,
    pub leeway: f64,
    pub required_claims: Vec<String>,
    pub max_token_size: usize,
    pub jwks_ttl: Duration,
    pub refresh_interval: Duration,
    pub jwt_ttl: u64,
    pub active_ttl: u64,
    pub negative_ttl: u64,
    pub required_scopes: Vec<String>,
    pub any: bool,
    pub scope_claims: Vec<String>,
    pub consumer_claim: Vec<String>,
    pub consumer_by: Vec<String>,
    pub consumer_required: bool,
    pub anonymous: Option<String>,
    pub groups_claim: Option<String>,
    pub upstream_headers: Vec<(HeaderName, String)>,
    pub clear: Vec<HeaderName>,
    pub hide: bool,
    pub preflight: bool,
    pub realm: String,
    pub browser: Option<Browser>,
}

pub(super) struct Browser {
    pub store: Storage,
    pub login_limit: u64,
    pub refresh_tokens: bool,
    pub redirect: Option<String>,
    pub callback: Option<String>,
    pub pkce: bool,
    pub scopes: String,
    pub extra: Vec<(String, String)>,
    pub methods: Vec<String>,
    pub logout: Option<String>,
    pub origins: Vec<String>,
    pub post: Option<String>,
    pub end_session: Option<String>,
    pub revocation: Option<String>,
    pub revoke: Vec<String>,
    pub hint: bool,
    pub client_param: String,
    pub redirect_param: String,
    pub cognito: bool,
    pub entra: bool,
    pub forward_access: Option<HeaderName>,
    pub forward_id: Option<HeaderName>,
}

const ALGS: &[&str] = &[
    "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA",
];
const METHODS: &[&str] = &["bearer", "introspection", "session", "authorization_code"];
const RESERVED: &[&str] = &[
    "cookie",
    "x-consumer-id",
    "x-consumer-custom-id",
    "x-consumer-username",
    "x-credential-identifier",
    "x-anonymous-consumer",
    "x-consumer-groups",
    "x-authenticated-groups",
    "te",
    "via",
    "upgrade",
    "connection",
    "x-forwarded-for",
    "x-forwarded-proto",
    "x-forwarded-host",
    "x-forwarded-port",
    "x-forwarded-path",
    "x-forwarded-prefix",
    "x-real-ip",
    "x-kong-request-id",
    "host",
    "proxy",
    "proxy-connection",
    "content-length",
    "transfer-encoding",
    "keep-alive",
    "expect",
];

fn integer(r: &mut ConfigReader, field: &'static str, default: u64, min: u64, max: u64) -> u64 {
    match r.value(field) {
        None => return default,
        Some(Value::Null) => r.error(field, ERR_REQUIRED),
        Some(v) => match v.as_f64() {
            Some(n) if n.fract() == 0.0 && (min as f64..=max as f64).contains(&n) => {
                return n as u64;
            }
            Some(n) if n.fract() == 0.0 => {
                r.error(field, format!("value should be between {min} and {max}"))
            }
            _ => r.error(field, "expected an integer"),
        },
    }
    default
}
fn check(s: &str, options: &[&str]) -> Result<(), String> {
    if s.is_empty() {
        Err("length must be at least 1".into())
    } else if !options.is_empty() && !options.contains(&s) {
        Err(format!("expected one of: {}", options.join(", ")))
    } else {
        Ok(())
    }
}
fn opt(r: &mut ConfigReader, f: &'static str) -> Option<String> {
    let s = r.opt_string(f)?;
    if let Err(e) = check(&s, &[]) {
        r.error(f, e);
    }
    Some(s)
}
fn choice(r: &mut ConfigReader, f: &'static str, options: &[&str]) -> String {
    if r.value(f).is_some_and(Value::is_null) {
        r.error(f, ERR_REQUIRED);
    }
    let s = r.string(f, options[0]);
    if let Err(e) = check(&s, options) {
        r.error(f, e);
    }
    s
}
fn list(r: &mut ConfigReader, f: &'static str, default: &[&str], options: &[&str]) -> Vec<String> {
    if !default.is_empty() && f != "revoke_token_types" && r.value(f).is_some_and(Value::is_null) {
        r.error(f, ERR_REQUIRED);
    }
    let items = if matches!(r.value(f),Some(Value::Object(m)) if m.is_empty()) {
        vec![]
    } else {
        r.string_array(f, Some(default), |s| check(s, options))
    };
    if items.is_empty() && matches!(f, "auth_methods" | "allowed_algs" | "revoke_token_types") {
        r.error(f, "length must be at least 1");
    }
    items
}
fn flag(r: &mut ConfigReader, f: &'static str, default: bool) -> bool {
    if f != "logout_id_token_hint" && r.value(f).is_some_and(Value::is_null) {
        r.error(f, ERR_REQUIRED);
    }
    r.bool(f, Some(default)).unwrap_or(default)
}
fn destinations(r: &mut ConfigReader) -> (Vec<HeaderName>, Vec<(HeaderName, String)>) {
    let mut seen = HashMap::new();
    let mut headers = vec![];
    let mut add = |r: &mut ConfigReader, field: &str, name: &str, source: &'static str| {
        if let Err(e) = validate_header_name(name) {
            r.error(field, e);
            return None;
        }
        let Ok(h) = HeaderName::from_bytes(name.as_bytes()) else {
            r.error(field, "invalid header name");
            return None;
        };
        let normalized = normalized_header_name(&h);
        if RESERVED.contains(&normalized.as_ref())
            || (normalized == "authorization" && source != "forward_access_token")
        {
            r.error(field, format!("config.{source} cannot be {name}"));
        } else if let Some(old) = seen.insert(normalized.into_owned(), source) {
            r.error(
                field,
                format!("config.{source} uses header {name} already set by config.{old}"),
            );
        }
        Some(h)
    };
    for field in ["forward_access_token", "forward_id_token"] {
        if let Some(name) = opt(r, field) {
            add(r, field, &name, field);
        }
    }
    match r.value("upstream_headers") {
        None | Some(Value::Null) => (),
        Some(Value::Object(m)) if m.is_empty() => (),
        Some(Value::Array(items)) => {
            for (i, v) in items.iter().enumerate() {
                let prefix = format!("upstream_headers[{i}]");
                let mut item = ConfigReader::new(v);
                let name = opt(&mut item, "header");
                let claim = opt(&mut item, "claim");
                if name.is_none() {
                    item.error("header", ERR_REQUIRED);
                }
                if claim.is_none() {
                    item.error("claim", ERR_REQUIRED);
                }
                if let Err(errors) = item.finish() {
                    for err in errors {
                        r.error(
                            &format!("{prefix}{}", err.path.strip_prefix("config").unwrap_or("")),
                            err.message,
                        );
                    }
                } else if let Some(h) = add(
                    r,
                    &format!("{prefix}.header"),
                    &name.unwrap(),
                    "upstream_headers",
                ) {
                    headers.push((h, claim.unwrap()));
                }
            }
        }
        _ => r.error("upstream_headers", "expected an array"),
    }
    (
        seen.into_keys()
            .map(|name| HeaderName::try_from(name).expect("normalized header name"))
            .collect(),
        headers,
    )
}

fn proxy(r: &mut ConfigReader, field: &'static str) -> Option<Authority> {
    let value = opt(r, field)?;
    urls::proxy(&value)
        .map_err(|e| r.error(field, format!("config.{field} {e}")))
        .ok()
}

impl Config {
    pub fn parse(raw: &Value, protocols: &[&str]) -> Result<Self, Vec<ConfigError>> {
        let mut r = ConfigReader::new(raw);
        if protocols
            .iter()
            .any(|p| !matches!(*p, "http" | "https" | "grpc" | "grpcs"))
        {
            return Err(vec![ConfigError::new(
                "protocols",
                "expected one of: grpc, grpcs, http, https",
            )]);
        }
        for field in ["realm", "session_cookie_name", "logout_allowed_origins"] {
            if r.value(field).is_some_and(Value::is_null) {
                r.error(field, ERR_REQUIRED);
            }
        }
        let provider = choice(
            &mut r,
            "provider",
            &[
                "generic", "keycloak", "okta", "auth0", "cognito", "entra", "google",
            ],
        );
        let cognito = provider == "cognito";
        let methods = list(&mut r, "auth_methods", &["bearer"], METHODS);
        let has = |method: &str| methods.iter().any(|m| m == method);
        let (bearer, introspection, session, code) = (
            has("bearer"),
            has("introspection"),
            has("session"),
            has("authorization_code"),
        );
        let (clear, upstream_headers) = destinations(&mut r);
        if introspection && !matches!(provider.as_str(), "generic" | "keycloak" | "okta") {
            r.error(
                "provider",
                format!("config.provider '{provider}' does not support RFC 7662 introspection"),
            );
        }
        let verify = flag(&mut r, "ssl_verify", true);
        let issuer = opt(&mut r, "issuer").unwrap_or_else(|| {
            r.error("issuer", ERR_REQUIRED);
            String::new()
        });
        let discovery = opt(&mut r, "discovery_url");
        let jwks_uri = opt(&mut r, "jwks_uri");
        let introspection_endpoint = opt(&mut r, "introspection_endpoint");
        for (f, v) in [
            ("issuer", Some(&issuer)),
            ("discovery_url", discovery.as_ref()),
            ("jwks_uri", jwks_uri.as_ref()),
            ("introspection_endpoint", introspection_endpoint.as_ref()),
            (
                "end_session_endpoint",
                opt(&mut r, "end_session_endpoint").as_ref(),
            ),
            (
                "revocation_endpoint",
                opt(&mut r, "revocation_endpoint").as_ref(),
            ),
        ] {
            if let Some(s) = v.filter(|s| !s.is_empty())
                && let Err(e) = urls::provider(s, verify)
            {
                r.error(f, format!("config.{f} {e}"));
            }
        }
        let discovery_url = discovery.unwrap_or_else(|| {
            format!(
                "{}/.well-known/openid-configuration",
                issuer.strip_suffix('/').unwrap_or(&issuer)
            )
        });
        let audiences = list(&mut r, "audiences", &[], &[]);
        if (bearer || introspection) && audiences.is_empty() {
            r.error("audiences", "config.audiences must list at least one audience when 'bearer' or 'introspection' is enabled");
        }
        let client_id = opt(&mut r, "client_id").unwrap_or_default();
        let client_secret = r
            .referenceable("client_secret")
            .inspect(|s| {
                if s.is_empty() {
                    r.error("client_secret", "length must be at least 1");
                }
            })
            .unwrap_or_default();
        let client_auth_method = choice(
            &mut r,
            "client_auth_method",
            &["client_secret_basic", "client_secret_post", "none"],
        );
        if introspection || session || code {
            if client_id.is_empty() {
                r.error("client_id", "config.client_id is required for 'introspection', 'session' and 'authorization_code'");
            }
            if client_auth_method != "none" && client_secret.is_empty() {
                r.error(
                    "client_secret",
                    "config.client_secret is required unless config.client_auth_method is 'none'",
                );
            }
        }
        let pkce = flag(&mut r, "pkce", true);
        if !pkce && client_auth_method == "none" {
            r.error(
                "pkce",
                "config.client_auth_method 'none' (public client) requires config.pkce = true",
            );
        }
        let introspect_jwts = flag(&mut r, "introspect_jwts", false);
        if introspect_jwts && !introspection {
            r.error(
                "introspect_jwts",
                "config.introspect_jwts requires 'introspection' in config.auth_methods",
            );
        }

        let groups_claim = opt(&mut r, "groups_claim").or_else(|| match provider.as_str() {
            "keycloak" | "okta" | "entra" => Some("groups".into()),
            "cognito" => Some("cognito:groups".into()),
            _ => None,
        });
        let mut config = Self {
            browser: None,
            issuer,
            discovery_url,
            jwks_uri,
            introspection_endpoint,
            client_id,
            client_secret,
            client_auth_method,
            verify,
            bearer,
            introspection,
            introspect_jwts,
            audiences,
            groups_claim,
            upstream_headers,
            clear,
            timeout: Duration::from_millis(integer(&mut r, "timeout", 5000, 1, 60000)),
            http_proxy: proxy(&mut r, "http_proxy"),
            https_proxy: proxy(&mut r, "https_proxy"),
            unavailable: StatusCode::from_u16(integer(
                &mut r,
                "provider_unavailable_status",
                503,
                500,
                599,
            ) as u16)
            .unwrap(),
            audience_claim: opt(&mut r, "audience_claim")
                .unwrap_or_else(|| if cognito { "client_id" } else { "aud" }.into()),
            allowed_algs: list(&mut r, "allowed_algs", &["RS256", "PS256", "ES256"], ALGS),
            token_types: list(&mut r, "token_types", &[], &[]),
            leeway: integer(&mut r, "leeway", 30, 0, 300) as f64,
            required_claims: list(&mut r, "required_claims", &["exp"], &[]),
            max_token_size: integer(&mut r, "max_token_size", 8192, 512, 65536) as usize,
            jwks_ttl: Duration::from_secs(integer(&mut r, "jwks_cache_ttl", 3600, 60, 86400)),
            refresh_interval: Duration::from_secs(integer(
                &mut r,
                "jwks_refresh_min_interval",
                30,
                1,
                3600,
            )),
            jwt_ttl: integer(&mut r, "jwt_cache_ttl", 60, 0, 3600),
            active_ttl: integer(&mut r, "introspection_cache_ttl", 60, 0, 3600),
            negative_ttl: integer(&mut r, "introspection_negative_ttl", 5, 0, 300),
            required_scopes: list(&mut r, "required_scopes", &[], &[]),
            any: choice(&mut r, "scopes_match", &["all", "any"]) == "any",
            scope_claims: list(&mut r, "scope_claims", &["scope", "scp"], &[]),
            consumer_claim: list(&mut r, "consumer_claim", &[], &[]),
            consumer_by: list(
                &mut r,
                "consumer_by",
                &["username", "custom_id"],
                &["id", "username", "custom_id"],
            ),
            consumer_required: flag(&mut r, "consumer_required", true),
            anonymous: opt(&mut r, "anonymous"),
            hide: flag(&mut r, "hide_credentials", true),
            preflight: flag(&mut r, "run_on_preflight", true),
            realm: opt(&mut r, "realm").unwrap_or_else(|| "kyorux".into()),
        };
        config.browser = browser(r, protocols, &provider, (session, code), &config, raw, pkce)?;
        Ok(config)
    }
}

fn browser(
    mut reader: ConfigReader,
    protocols: &[&str],
    provider: &str,
    (session, code): (bool, bool),
    config: &Config,
    raw: &Value,
    pkce: bool,
) -> Result<Option<Browser>, Vec<ConfigError>> {
    let r = &mut reader;
    let cognito = provider == "cognito";
    let refresh_tokens = flag(r, "refresh_tokens", true);
    let redirect = opt(r, "redirect_uri");
    let logout = opt(r, "logout_path");
    let post = opt(r, "post_logout_redirect_uri");
    if let Some(url) = &post
        && !url
            .split_once("://")
            .is_some_and(|(s, a)| !s.is_empty() && !a.is_empty() && !a.starts_with('/'))
    {
        r.error("post_logout_redirect_uri", "missing host in url");
    }
    if let Some(path) = &logout
        && let Err(e) = crate::validate_path(path)
    {
        r.error("logout_path", e);
    }
    let scopes = list(r, "scopes", &["openid"], &[]);
    let mut extra = vec![];
    if let Some(v) = r.value("extra_auth_params").filter(|v| !v.is_null()) {
        if let Some(map) = v.as_object() {
            for (k, v) in map {
                if let Some(value) = v.as_str() {
                    extra.push((k.clone(), value.to_owned()));
                }
                if !v.is_string() {
                    r.error(&format!("extra_auth_params.{k}"), "expected a string");
                } else if k.is_empty() || v == "" {
                    r.error(
                        &format!("extra_auth_params.{k}"),
                        "length must be at least 1",
                    );
                }
            }
        } else {
            r.error("extra_auth_params", "expected a map");
        }
    }
    let secret = r.referenceable("session_secret");
    if secret.as_deref() == Some("") {
        r.error("session_secret", "length must be at least 1");
    }
    let fallbacks: Vec<_> = list(r, "session_secret_fallbacks", &[], &[])
        .into_iter()
        .enumerate()
        .filter_map(|(i, value)| {
            let path = format!("session_secret_fallbacks[{i}]");
            let secret = r.resolve_reference(&path, value)?;
            if secret.is_empty() || (session && secret.len() < 32) {
                r.error(
                    &path,
                    "config.session_secret_fallbacks values must be at least 32 bytes",
                );
            }
            Some(secret)
        })
        .collect();
    let storage = choice(r, "session_storage", &["cookie", "redis"]);
    let redis = r.value("redis").filter(|v| !v.is_null());
    let mut redis_config = None;
    if let Some(record) = redis {
        if record.is_object() {
            redis_config = Some(redis_pool::parse(r, record, false));
        } else {
            r.error("redis", "expected a record");
        }
    }
    let cookie = r.string("session_cookie_name", "kyorux");
    if HeaderName::from_bytes(cookie.as_bytes()).is_err() {
        r.error("session_cookie_name",r#"contains one or more invalid characters. ASCII control characters (0-31;127), space, tab and the characters ()<>@,;:\"/?={}[] are not allowed."#);
    }
    let secure = flag(r, "session_cookie_secure", true);
    let same = choice(r, "session_cookie_samesite", &["Lax", "Strict", "None"]);
    let login_limit = integer(r, "session_login_rate_limit", 20, 0, 1_000_000);
    let idle = integer(r, "session_idle_timeout", 900, 60, 2592000);
    let absolute = integer(r, "session_absolute_timeout", 86400, 60, 31536000);
    let revoke = flag(r, "revoke_tokens_on_logout", false);
    let tokens = &["refresh_token", "access_token"];
    let types = list(
        r,
        "revoke_token_types",
        if cognito || provider == "auth0" {
            &tokens[..1]
        } else {
            tokens
        },
        tokens,
    );
    let hint = flag(r, "logout_id_token_hint", !cognito);
    let mut param = |field, default| {
        let v = r.string(field, default);
        if v.is_empty()
            || !v
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
        {
            r.error(field, format!("invalid value: {v}"));
        }
        v
    };
    let to = param(
        "logout_redirect_param",
        if cognito {
            "logout_uri"
        } else {
            "post_logout_redirect_uri"
        },
    );
    let id = param("logout_client_id_param", "client_id");
    if to == id || to == "id_token_hint" || id == "id_token_hint" {
        r.error("logout_redirect_param","config.logout_redirect_param and config.logout_client_id_param must be distinct and cannot be id_token_hint");
    }
    let mut origins = vec![];
    if !matches!(r.value("logout_allowed_origins"),Some(Value::Object(m)) if m.is_empty()) {
        origins = r.string_array("logout_allowed_origins", Some(&[]), urls::origin);
    }
    let methods = list(
        r,
        "unauth_redirect_methods",
        &["GET", "HEAD"],
        &["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    );
    if code && !session {
        r.error(
            "auth_methods",
            "'authorization_code' requires 'session' in config.auth_methods",
        );
    }
    if session {
        if cognito && logout.is_some() && post.is_none() {
            r.error("post_logout_redirect_uri","config.provider 'cognito' with config.logout_path needs config.post_logout_redirect_uri (one of the app client's allowed sign-out URLs)");
        }
        if !protocols.iter().any(|p| matches!(*p, "http" | "https")) {
            r.error(
                "auth_methods",
                "'session' and 'authorization_code' need the http or https protocol",
            );
        }
        if storage == "redis"
            && redis
                .and_then(|v| v["host"].as_str())
                .is_none_or(str::is_empty)
        {
            r.error(
                "redis.host",
                "config.redis.host is required when config.session_storage is 'redis'",
            );
        }
        if logout.as_ref().is_some_and(|s| !urls::plain(s)) {
            r.error("logout_path","config.logout_path must be a plain path (no percent escapes, ';', '//' or dot segments)");
        }
        match &secret {
            None => r.error(
                "session_secret",
                "config.session_secret is required for 'session'",
            ),
            Some(s) if s.len() < 32 => r.error(
                "session_secret",
                "config.session_secret must be at least 32 bytes",
            ),
            _ => (),
        }
    }
    let mut callback = None;
    if code {
        let Some(url) = &redirect else {
            r.error(
                "redirect_uri",
                "config.redirect_uri is required for 'authorization_code'",
            );
            return reader.finish().map(|_| None);
        };
        let Some((_, rest)) = url
            .split_once("://")
            .filter(|(s, a)| !s.is_empty() && !a.is_empty() && !a.starts_with('/'))
        else {
            r.error(
                "redirect_uri",
                "config.redirect_uri must be an absolute URL",
            );
            return reader.finish().map(|_| None);
        };
        let path = rest.split(['?', '#']).next().unwrap();
        let path = &path[path.find('/').unwrap_or(path.len())..];
        callback = Some(path.to_owned());
        if matches!(path, "" | "/") {
            r.error(
                "redirect_uri",
                "config.redirect_uri must have a path other than /",
            );
        } else if !urls::plain(path) {
            r.error("redirect_uri","config.redirect_uri must have a plain path (no percent escapes, ';', '//' or dot segments)");
        }
        if !scopes.iter().any(|s| s == "openid") {
            r.error("scopes", "config.scopes must include 'openid'");
        }
        if logout.as_deref() == Some(path) {
            r.error(
                "logout_path",
                "config.logout_path and the path of config.redirect_uri must differ",
            );
        }
    }

    reader.finish()?;
    if !session {
        return Ok(None);
    }
    let secret = secret.unwrap();
    let mut pool = None;
    if storage == "redis" {
        let mut settings = redis_config.unwrap();
        if settings.ssl && settings.ssl_verify && settings.server_name.is_none() {
            settings.server_name = Some(settings.host.clone());
        }
        pool = Some(RedisPool::new(settings));
    }
    // Hash configured URL strings, before discovery defaults and proxy parsing.
    let policy = Policy {
        issuer: &config.issuer,
        client_id: &config.client_id,
        discovery_url: raw["discovery_url"].as_str().unwrap_or_default(),
        jwks_uri: config.jwks_uri.as_deref().unwrap_or_default(),
        ssl_verify: config.verify,
        http_proxy: raw["http_proxy"].as_str().unwrap_or_default(),
        https_proxy: raw["https_proxy"].as_str().unwrap_or_default(),
        allowed_algs: &config
            .allowed_algs
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        leeway: config.leeway as u32,
        pkce,
    };
    let mut settings = SessionConfig::oidc(&policy, &cookie, idle as u32, absolute as u32);
    settings.secure = secure;
    settings.same_site = match same.as_str() {
        "Strict" => SameSite::Strict,
        "None" => SameSite::None,
        _ => SameSite::Lax,
    };
    let store = Storage::new(settings, &secret, &fallbacks, pool).map_err(|_| {
        vec![ConfigError::new(
            "config.session_cookie_name",
            "invalid session cookie name or length",
        )]
    })?;
    let header = |k: &str| {
        raw[k]
            .as_str()
            .map(|s| s.parse().expect("validated destination"))
    };
    Ok(Some(Browser {
        login_limit,
        refresh_tokens,
        store,
        redirect: redirect.filter(|_| code),
        callback,
        pkce,
        scopes: scopes.join(" "),
        extra,
        methods,
        logout,
        origins,
        post,
        end_session: raw["end_session_endpoint"].as_str().map(str::to_owned),
        revocation: raw["revocation_endpoint"].as_str().map(str::to_owned),
        revoke: if revoke { types } else { vec![] },
        hint,
        client_param: id,
        redirect_param: to,
        cognito,
        entra: provider == "entra",
        forward_access: header("forward_access_token"),
        forward_id: header("forward_id_token"),
    }))
}
