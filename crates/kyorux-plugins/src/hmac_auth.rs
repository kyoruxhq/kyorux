//! HTTP signatures from kong/plugins/hmac-auth/access.lua.
use std::sync::{Arc, LazyLock};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use base64::{Engine, engine::general_purpose::STANDARD};
use http::{HeaderValue, StatusCode, header::WWW_AUTHENTICATE};
use kyorux_pdk::schema::{ConfigReader, ERR_REQUIRED};
use kyorux_pdk::{
    ConfigError, Credential, DefaultsProfile, Flow, HttpCtx, LocalResponse, PdkResult,
    PluginFactory, PluginInstance, PluginScope,
};
use openssl::{hash::MessageDigest, sha::sha256};
use regex::Regex;
use serde_json::Value;
use subtle::ConstantTimeEq;

use crate::auth::{decode_base64, hmac, set_anonymous, set_consumer, to_consumer};
use crate::http_util::parse_http_time;

pub const NAME: &str = "hmac-auth";
const INVALID: &str = "HMAC signature cannot be verified";
const MISMATCH: &str = "HMAC signature does not match";
const BAD_DATE: &str = "HMAC signature cannot be verified, a valid date or x-date header is required for HMAC Authentication";
const ALGORITHMS: &[&str] = &["hmac-sha1", "hmac-sha256", "hmac-sha384", "hmac-sha512"];
static FIELDS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"[Hh]mac\s*username="(.+)",\s*algorithm="(.+)",\s*headers="(.+)",\s*signature="(.+)""#,
    )
    .unwrap()
});

pub struct HmacAuthFactory(DefaultsProfile);

impl HmacAuthFactory {
    pub fn new(defaults: DefaultsProfile) -> Self {
        Self(defaults)
    }
}

impl PluginFactory for HmacAuthFactory {
    fn name(&self) -> &'static str {
        NAME
    }
    fn version(&self) -> &'static str {
        crate::KONG_VERSION
    }
    fn priority(&self) -> i32 {
        1030
    }
    fn no_consumer(&self) -> bool {
        true
    }

    fn build(
        &self,
        config: &Value,
        _: PluginScope,
    ) -> Result<Arc<dyn PluginInstance>, Vec<ConfigError>> {
        let mut r = ConfigReader::new(config);
        let secure = self.0.pick(true, false);
        let mut boolean = |field, default| {
            if r.value(field) == Some(&Value::Null) {
                r.error(field, ERR_REQUIRED);
            }
            r.bool(field, Some(default)).unwrap()
        };
        let hide = boolean("hide_credentials", secure);
        let require_signed_date = boolean("require_signed_date", secure);
        let require_signed_target = boolean("require_signed_target", secure);
        let validate_body = boolean("validate_request_body", false);
        let skew = r.opt_number("clock_skew").unwrap_or(300.);
        if skew <= 0. {
            r.error("clock_skew", "value must be greater than 0");
        }
        let algorithms = r.string_array(
            "algorithms",
            Some(self.0.pick(&ALGORITHMS[1..], ALGORITHMS)),
            |v| {
                if ALGORITHMS.contains(&v) {
                    Ok(())
                } else {
                    Err(format!("expected one of: {}", ALGORITHMS.join(", ")))
                }
            },
        );
        let enforced = r.string_array("enforce_headers", Some(&[]), |v| {
            if v.is_empty() {
                Err("length must be at least 1".into())
            } else {
                Ok(())
            }
        });
        let anonymous = r.opt_string("anonymous");
        let realm = r.opt_string("realm");
        for (field, val) in [("anonymous", &anonymous), ("realm", &realm)] {
            if val.as_deref() == Some("") {
                r.error(field, "length must be at least 1");
            }
        }
        let challenge = realm.map_or_else(|| "hmac".to_owned(), |v| format!("hmac realm=\"{v}\""));
        let challenge = HeaderValue::try_from(challenge).unwrap_or_else(|_| {
            r.error("realm", "invalid characters for a header value");
            HeaderValue::from_static("hmac")
        });
        r.finish()?;
        Ok(Arc::new(HmacAuth {
            hide,
            require_signed_date,
            require_signed_target,
            validate_body,
            skew,
            algorithms,
            enforced,
            anonymous,
            challenge,
        }))
    }
}

struct HmacAuth {
    hide: bool,
    require_signed_date: bool,
    require_signed_target: bool,
    validate_body: bool,
    skew: f64,
    algorithms: Vec<String>,
    enforced: Vec<String>,
    anonymous: Option<String>,
    challenge: HeaderValue,
}

fn signed_data(ctx: &HttpCtx, names: &[&str]) -> Vec<u8> {
    // request_uri retains original escaping, query order and repeated keys.
    let mut line = ctx
        .request_line
        .split(|b| *b == b' ')
        .filter(|s| !s.is_empty());
    let target = line.nth(1);
    let version = line.next().unwrap_or(b"HTTP/1.1");
    let write_target = |data: &mut Vec<u8>| {
        if let Some(target) = target {
            data.extend_from_slice(target);
        } else {
            data.extend_from_slice(ctx.request.path.as_bytes());
            if let Some(query) = &ctx.request.raw_query {
                data.push(b'?');
                data.extend_from_slice(query.as_bytes());
            }
        }
    };
    let method = ctx.upstream.method.as_str();
    let mut data = Vec::new();
    for (i, &name) in names.iter().enumerate() {
        if i > 0 {
            data.push(b'\n');
        }
        let value = ctx.upstream.headers.get(name).or_else(|| {
            if name.contains('_') {
                ctx.upstream.headers.get(name.replace('_', "-"))
            } else {
                None
            }
        });
        match (name, value) {
            ("request-line", _) => {
                data.extend_from_slice(method.as_bytes());
                data.push(b' ');
                write_target(&mut data);
                data.push(b' ');
                data.extend_from_slice(version);
            }
            ("@request-target", _) => {
                data.extend_from_slice(b"@request-target: ");
                data.extend_from_slice(method.to_ascii_lowercase().as_bytes());
                data.push(b' ');
                write_target(&mut data);
            }
            _ => {
                data.extend_from_slice(name.as_bytes());
                data.push(b':');
                if let Some(value) = value {
                    data.push(b' ');
                    data.extend_from_slice(value.as_bytes());
                }
            }
        }
    }
    data
}

fn valid_body(ctx: &HttpCtx) -> bool {
    let Ok(body) = ctx.get_raw_body(None) else {
        return false;
    };
    let Some(received) = ctx.upstream.headers.get("digest") else {
        return body.is_empty();
    };
    let digest = format!("SHA-256={}", STANDARD.encode(sha256(body)));
    digest.as_bytes().ct_eq(received.as_bytes()).into()
}

impl HmacAuth {
    fn authenticate(&self, ctx: &mut HttpCtx, now: u64) -> PdkResult<Option<&'static str>> {
        let headers = &ctx.upstream.headers;
        if !headers.contains_key("authorization") && !headers.contains_key("proxy-authorization") {
            return Ok(Some("Unauthorized"));
        }
        let recent = |name: &str| {
            headers
                .get(name)
                .and_then(|v| parse_http_time(v.to_str().ok()?))
                .is_some_and(|date| now.abs_diff(date) as f64 <= self.skew)
        };
        let date = recent("date");
        let x_date = recent("x-date");
        if !date && !x_date {
            return Ok(Some(BAD_DATE));
        }

        // Retain the selected header while removing it from the live request.
        let mut name = "proxy-authorization";
        let mut auth = headers.get(name).cloned();
        let parse = |v: &HeaderValue| v.to_str().ok().is_some_and(|v| FIELDS.is_match(v));
        if !auth.as_ref().is_some_and(parse) {
            name = "authorization";
            auth = headers.get(name).cloned();
        }
        if self.hide {
            ctx.upstream.clear_header(name);
        }
        let Some(fields) = auth
            .as_ref()
            .and_then(|v| FIELDS.captures(v.to_str().ok()?))
        else {
            return Ok(Some(INVALID));
        };
        let username = &fields[1];
        let algorithm = &fields[2];
        let names: Vec<_> = fields[3].split(' ').collect();
        let signed = |name| names.iter().any(|h| h.eq_ignore_ascii_case(name));
        if self.enforced.iter().any(|h| !names.contains(&h.as_str()))
            || self.require_signed_date && !signed("date") && !signed("x-date")
            || self.require_signed_target
                && !names.contains(&"@request-target")
                && !names.contains(&"request-line")
            || !self.algorithms.iter().any(|a| a == algorithm)
        {
            return Ok(Some(INVALID));
        }
        // Kyorux #106 requires every signed date to be recent.
        if self.require_signed_date && ((signed("date") && !date) || (signed("x-date") && !x_date))
        {
            return Ok(Some(BAD_DATE));
        }
        let Some(record) = ctx
            .entities()
            .select_by("hmacauth_credentials", "username", username)
        else {
            return Ok(Some(INVALID));
        };
        let digest = match algorithm {
            "hmac-sha1" => MessageDigest::sha1(),
            "hmac-sha256" => MessageDigest::sha256(),
            "hmac-sha384" => MessageDigest::sha384(),
            "hmac-sha512" => MessageDigest::sha512(),
            _ => return Ok(Some(INVALID)),
        };
        let Some(secret) = record["secret"].as_str() else {
            return Ok(Some(INVALID));
        };
        let expected = hmac(digest, secret.as_bytes(), &signed_data(ctx, &names))?;
        let verified =
            decode_base64(fields[4].as_bytes()).is_some_and(|v| bool::from(expected.ct_eq(&v)));
        if !verified || self.validate_body && !valid_body(ctx) {
            return Ok(Some(MISMATCH));
        }
        let id = record["consumer"]["id"].as_str().unwrap_or_default();
        let consumer = ctx
            .entities()
            .select("consumers", id)
            .map(|c| to_consumer(&c));
        let credential = Credential {
            id: record["id"].as_str().unwrap_or_default().into(),
            consumer_id: Some(id.into()),
        };
        set_consumer(ctx, consumer, Some((credential, username)));
        ctx.shared
            .insert(crate::auth::CredentialUsername(username.to_owned()));
        Ok(None)
    }
}

#[async_trait]
impl PluginInstance for HmacAuth {
    fn instrumented_phases(&self) -> kyorux_pdk::InstrumentedPhases {
        kyorux_pdk::InstrumentedPhases {
            access: true,
            header_filter: false,
        }
    }

    fn needs_request_body(&self) -> bool {
        self.validate_body
    }
    async fn access(&self, ctx: &mut HttpCtx) -> PdkResult<Flow> {
        if self.anonymous.is_some() && ctx.client.is_authenticated() {
            return Ok(Flow::Continue);
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let Some(error) = self.authenticate(ctx, now)? else {
            return Ok(Flow::Continue);
        };
        if let Some(anonymous) = &self.anonymous {
            return Ok(set_anonymous(ctx, anonymous));
        }
        Ok(Flow::Exit(
            LocalResponse::error(StatusCode::UNAUTHORIZED, Some(error))
                .with_header(WWW_AUTHENTICATE, self.challenge.clone()),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::{HeaderMap, Method};
    use kyorux_pdk::{MemoryStore, RequestInfo, SharedDicts};
    use serde_json::json;

    #[test]
    fn signed_target_requires_the_canonical_pseudo_header() {
        // Rust-only: Kong's target requirement matches differently cased names.
        let mut entities = MemoryStore::new();
        entities.insert("hmacauth_credentials", json!({"id":"key", "username":"client", "secret":"sample", "consumer":{"id":"consumer"}}), &["username"]);
        let entities = Arc::new(entities);
        let plugin = HmacAuth {
            hide: true,
            require_signed_date: true,
            require_signed_target: true,
            validate_body: false,
            skew: 300.0,
            algorithms: vec!["hmac-sha256".into()],
            enforced: vec![],
            anonymous: None,
            challenge: HeaderValue::from_static("hmac"),
        };
        let date = "Tue, 22 Dec 2026 07:00:00 GMT";
        for (target, valid) in [
            ("@Request-Target", false),
            ("Request-Line", false),
            ("@request-target", true),
            ("request-line", true),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert("date", HeaderValue::from_static(date));
            let mut ctx = HttpCtx::new(
                RequestInfo {
                    method: Method::GET,
                    scheme: "http".into(),
                    host: "example.test".into(),
                    path: "/original".into(),
                    raw_query: None,
                    headers,
                    client_ip: "127.0.0.1".parse().unwrap(),
                },
                entities.clone(),
                Arc::new(SharedDicts::new()),
            );
            ctx.request_line = bytes::Bytes::from_static(b"GET /original HTTP/1.1");
            if target == "request-line" {
                ctx.upstream
                    .headers
                    .insert("request-line", HeaderValue::from_static("literal-value"));
                assert_eq!(signed_data(&ctx, &[target]), b"GET /original HTTP/1.1");
            }
            let signature = STANDARD.encode(
                hmac(
                    MessageDigest::sha256(),
                    b"sample",
                    &signed_data(&ctx, &["date", target]),
                )
                .unwrap(),
            );
            ctx.upstream.headers.insert("authorization", format!(r#"hmac username="client", algorithm="hmac-sha256", headers="date {target}", signature="{signature}""#).parse().unwrap());
            assert_eq!(
                plugin
                    .authenticate(&mut ctx, parse_http_time(date).unwrap())
                    .unwrap()
                    .is_none(),
                valid
            );
        }
    }
}
