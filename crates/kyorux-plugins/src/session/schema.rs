use std::sync::LazyLock;

use base64::{Engine, engine::general_purpose::STANDARD};
use kyorux_pdk::{ConfigError, schema::ConfigReader};
use kyorux_session::{Codec, Config, SameSite};
use serde_json::Value;

use super::SessionPlugin;

// The Lua schema generates this default once, shared by plugin instances.
static DEFAULT_SECRET: LazyLock<Result<String, openssl::error::ErrorStack>> = LazyLock::new(|| {
    let mut secret = [0; 32];
    let mut replacements = [0; 3];
    openssl::rand::rand_bytes(&mut secret)?;
    openssl::rand::rand_bytes(&mut replacements)?;
    let encoded = STANDARD.encode(secret);
    Ok(encoded
        .bytes()
        .map(|byte| match byte {
            b'/' => b'0' + replacements[0] % 10,
            b'+' => b'A' + replacements[1] % 26,
            b'=' => b'a' + replacements[2] % 26,
            _ => byte,
        })
        .map(char::from)
        .collect())
});

/// Process-local default shared by the runtime and Admin API schema.
pub fn default_secret() -> Result<&'static str, &'static openssl::error::ErrorStack> {
    DEFAULT_SECRET.as_deref()
}

fn normalize(mut config: Value) -> Value {
    if let Some(fields) = config.as_object_mut() {
        for (old, new) in [
            ("cookie_lifetime", "rolling_timeout"),
            ("cookie_idletime", "idling_timeout"),
            ("cookie_discard", "stale_ttl"),
            ("cookie_samesite", "cookie_same_site"),
            ("cookie_httponly", "cookie_http_only"),
            ("cookie_persistent", "remember"),
        ] {
            if let Some(mut value) = fields.remove(old) {
                if old == "cookie_samesite" && value == "off" {
                    value = "Lax".into();
                }
                if old == "cookie_idletime" && value.is_null() {
                    value = 0.into();
                }
                fields.insert(new.into(), value);
            }
        }
    }
    config
}

fn seconds(r: &mut ConfigReader<'_>, name: &'static str, default: u32) -> u32 {
    let Some(value) = r.opt_number(name) else {
        return default;
    };
    if value.fract() != 0.0 || !(0.0..=u32::MAX as f64).contains(&value) {
        r.error(name, "expected a non-negative integer number of seconds");
    }
    value as u32
}

fn choices(
    r: &mut ConfigReader<'_>,
    name: &'static str,
    default: &[&str],
    allowed: &[&str],
) -> Vec<String> {
    r.string_array(name, Some(default), |item| {
        if allowed.contains(&item) {
            Ok(())
        } else {
            Err(format!("expected one of: {}", allowed.join(", ")))
        }
    })
}

const HEADERS: &[&str] = &[
    "id",
    "audience",
    "subject",
    "timeout",
    "idling-timeout",
    "rolling-timeout",
    "absolute-timeout",
];

impl SessionPlugin {
    pub(super) fn parse(config: &Value) -> Result<Self, Vec<ConfigError>> {
        Self::parse_with_secret(config, None)
    }

    pub(super) fn parse_with_secret(
        config: &Value,
        resolved: Option<&str>,
    ) -> Result<Self, Vec<ConfigError>> {
        let config = normalize(config.clone());
        let mut r = ConfigReader::new(&config);
        // Deprecated no-op in Kong since lua-resty-session 4.
        r.opt_number("cookie_renew");
        match r.string("storage", "cookie").as_str() {
            "cookie" => (),
            "kong" => r.error(
                "storage",
                "storage=kong requires a database and is unavailable in DB-less mode",
            ),
            _ => r.error("storage", "expected one of: cookie, kong"),
        }
        let secret = if let Some(resolved) = resolved {
            r.opt_string("secret");
            Some(resolved.to_owned())
        } else {
            r.referenceable("secret")
        };
        if secret.as_deref() == Some("") {
            r.error("secret", "length must be at least 1");
        }
        let same_site = match r.string("cookie_same_site", "Strict").as_str() {
            "Lax" => SameSite::Lax,
            "None" => SameSite::None,
            "Default" => SameSite::Default,
            "Strict" => SameSite::Strict,
            _ => {
                r.error(
                    "cookie_same_site",
                    "expected one of: Strict, Lax, None, Default",
                );
                SameSite::Strict
            }
        };
        let cfg = Config {
            name: r.string("cookie_name", "session"),
            audience: r.string("audience", "default"),
            secure: r.bool("cookie_secure", Some(true)).unwrap(),
            http_only: r.bool("cookie_http_only", Some(true)).unwrap(),
            domain: r.opt_string("cookie_domain"),
            path: r.string("cookie_path", "/"),
            same_site,
            idle: seconds(&mut r, "idling_timeout", 900),
            rolling: seconds(&mut r, "rolling_timeout", 3600),
            absolute: seconds(&mut r, "absolute_timeout", 86400),
            stale_ttl: seconds(&mut r, "stale_ttl", 10),
            touch_threshold: 60,
            compression_threshold: 1024,
        };
        for field in ["cookie_path", "cookie_domain"] {
            if r.value(field)
                .and_then(Value::as_str)
                .is_some_and(|s| s.bytes().any(|b| b == b';' || b.is_ascii_control()))
            {
                r.error(field, "invalid cookie attribute");
            }
        }
        for field in [
            "cookie_path",
            "cookie_domain",
            "audience",
            "logout_query_arg",
            "logout_post_arg",
        ] {
            if r.value(field).and_then(Value::as_str) == Some("") {
                r.error(field, "length must be at least 1");
            }
        }
        let remember = r.bool("remember", None).unwrap_or(false);
        let persistent = Config {
            name: r.string("remember_cookie_name", "remember"),
            idle: 0,
            rolling: seconds(&mut r, "remember_rolling_timeout", 604800),
            absolute: seconds(&mut r, "remember_absolute_timeout", 2592000),
            ..cfg.clone()
        };
        let request_headers = choices(&mut r, "request_headers", &[], HEADERS);
        let response_headers = choices(&mut r, "response_headers", &[], HEADERS);
        let logout_methods = choices(
            &mut r,
            "logout_methods",
            &["POST", "DELETE"],
            &["GET", "POST", "DELETE"],
        );
        let query = r.string("logout_query_arg", "session_logout");
        let post = r.string("logout_post_arg", "session_logout");
        let read_body = r.bool("read_body_for_logout", None).unwrap_or(false);
        r.finish()?;
        let key = match &secret {
            Some(s) => s.as_bytes(),
            None => default_secret()
                .map_err(|_| {
                    vec![ConfigError::new(
                        "config.secret",
                        "unable to generate secret",
                    )]
                })?
                .as_bytes(),
        };
        let session = Codec::plugin(cfg.clone(), key, false).map_err(|_| {
            vec![ConfigError::new(
                "config.cookie_name",
                "invalid cookie name",
            )]
        })?;
        let remembered = Codec::plugin(persistent.clone(), key, true).map_err(|_| {
            vec![ConfigError::new(
                "config.remember_cookie_name",
                "invalid cookie name",
            )]
        })?;
        Ok(Self {
            audience: cfg.audience,
            name: cfg.name,
            session,
            remember: remember.then_some((persistent.name, remembered)),
            request_headers,
            response_headers,
            logout_methods,
            query,
            post,
            read_body,
        })
    }
}
