//! `key-auth`, ported from kyorux-gateway `kong/plugins/key-auth/`
//! (`handler.lua`, `schema.lua`).
//!
//! Not supported yet (rejected at config time or documented):
//! - Credential encryption at rest (Kyorux #23); DB-less keys are plaintext.
//! - Credential `ttl` (not available in DB-less).

use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use http::{HeaderName, HeaderValue, Method, StatusCode, header::WWW_AUTHENTICATE};
use kyorux_pdk::schema::{ConfigReader, ERR_REQUIRED, validate_header_name};
use kyorux_pdk::{
    ConfigError, Credential, DefaultsProfile, Flow, HttpCtx, LocalResponse, LogFields, PdkError,
    PdkResult, PluginFactory, PluginInstance, PluginScope,
};
use serde_json::Value;

use crate::auth::{set_anonymous, set_consumer, to_consumer};
use crate::request_transformer::query::{self, decode};

const ERR_DUPLICATE_API_KEY: &str = "Duplicate API key found";
const ERR_NO_API_KEY: &str = "No API key found in request";
const ERR_INVALID_AUTH_CRED: &str = "Unauthorized";

pub struct KeyAuthFactory {
    defaults: DefaultsProfile,
}

impl KeyAuthFactory {
    pub fn new(defaults: DefaultsProfile) -> Self {
        Self { defaults }
    }
}

impl PluginFactory for KeyAuthFactory {
    fn name(&self) -> &'static str {
        "key-auth"
    }

    fn priority(&self) -> i32 {
        1250
    }

    fn no_consumer(&self) -> bool {
        true
    }

    fn version(&self) -> &'static str {
        crate::KONG_VERSION
    }

    fn build(
        &self,
        config: &Value,
        _scope: PluginScope,
    ) -> Result<Arc<dyn PluginInstance>, Vec<ConfigError>> {
        let d = self.defaults;
        let mut r = ConfigReader::new(config);
        let key_names = r.string_array("key_names", Some(&["apikey"]), validate_header_name);
        let hide_credentials = r.bool("hide_credentials", Some(d.pick(true, false)));
        let anonymous = r.opt_string("anonymous");
        let key_in_header = r.bool("key_in_header", Some(true));
        let key_in_query = r.bool("key_in_query", Some(d.pick(false, true)));
        if r.value("key_in_body") == Some(&Value::Null) {
            r.error("key_in_body", ERR_REQUIRED);
        }
        let key_in_body = r.bool("key_in_body", Some(false));
        let run_on_preflight = r.bool("run_on_preflight", Some(true));
        let realm = r.opt_string("realm");
        let www_authenticate = match &realm {
            Some(realm) => HeaderValue::try_from(format!("Key realm=\"{realm}\"")).ok(),
            None => Some(HeaderValue::from_static("Key")),
        };
        if www_authenticate.is_none() {
            r.error("realm", "invalid characters for a header value");
        }
        r.finish()?;
        let mut hidden_headers = Vec::new();
        for name in &key_names {
            hidden_headers.extend(name.parse());
            if name.contains('_') {
                hidden_headers.extend(name.replace('_', "-").parse());
            }
        }
        Ok(Arc::new(KeyAuth {
            key_names,
            hidden_headers,
            hide_credentials: hide_credentials.unwrap_or_default(),
            anonymous,
            key_in_header: key_in_header.unwrap_or_default(),
            key_in_body: key_in_body.unwrap_or_default(),
            key_in_query: key_in_query.unwrap_or_default(),
            run_on_preflight: run_on_preflight.unwrap_or_default(),
            www_authenticate: www_authenticate.unwrap_or(HeaderValue::from_static("Key")),
        }))
    }
}

struct KeyAuth {
    key_names: Vec<String>,
    /// Header forms of `key_names`, including dashed aliases.
    hidden_headers: Vec<HeaderName>,
    hide_credentials: bool,
    anonymous: Option<String>,
    key_in_header: bool,
    key_in_query: bool,
    key_in_body: bool,
    run_on_preflight: bool,
    www_authenticate: HeaderValue,
}

/// A lookup result, mirroring the Lua value types the handler checks.
enum Found {
    Missing,
    Flag,
    Invalid,
    /// `type(v) == "string"`.
    One(String),
    /// `type(v) == "table"`: the parameter was sent more than once.
    Many,
}

// Keep uploads as bytes. Converting the other fields to JSON would make a
// binary file prevent both credential lookup and removal.
enum Body {
    Structured(Value),
    Form(query::Query),
    Multipart(Vec<(String, Bytes)>),
}

impl Body {
    async fn read(ctx: &HttpCtx) -> Option<Self> {
        let mime = ctx
            .upstream
            .headers
            .get("content-type")?
            .to_str()
            .ok()?
            .split(';')
            .next()?;
        if mime.eq_ignore_ascii_case("multipart/form-data") {
            return ctx
                .upstream
                .multipart_fields(None, None)
                .await
                .ok()
                .map(Self::Multipart);
        }
        // Match form credentials byte for byte. Lossy UTF-8 conversion could
        // otherwise turn an invalid octet into a valid key containing U+FFFD.
        if mime.eq_ignore_ascii_case("application/x-www-form-urlencoded") {
            return Some(Self::Form(query::parse_with_limit(
                ctx.get_raw_body(None).ok()?,
                ctx.limits.post,
            )));
        }
        ctx.get_body(None, None, None)
            .await
            .ok()
            .map(|(value, _)| Self::Structured(value))
    }

    fn lookup(&self, name: &str) -> Found {
        match self {
            Self::Structured(body) => match body.get(name) {
                Some(Value::String(s)) => Found::One(s.clone()),
                Some(Value::Array(_) | Value::Object(_)) => Found::Many,
                _ => Found::Missing,
            },
            Self::Form(fields) => match fields.get(name.as_bytes()).map(Vec::as_slice) {
                Some([Some(v)]) => {
                    std::str::from_utf8(v).map_or(Found::Invalid, |s| Found::One(s.to_owned()))
                }
                Some([None]) | None => Found::Missing,
                Some(_) => Found::Many,
            },
            Self::Multipart(fields) => {
                let mut values = fields.iter().filter(|(k, _)| k == name);
                match (values.next(), values.next()) {
                    (None, _) => Found::Missing,
                    (Some((_, v)), None) => {
                        std::str::from_utf8(v).map_or(Found::Invalid, |s| Found::One(s.to_owned()))
                    }
                    _ => Found::Many,
                }
            }
        }
    }

    fn hide(self, ctx: &mut HttpCtx, name: &str) -> PdkResult<()> {
        match self {
            Self::Structured(mut body) => {
                if let Some(fields) = body.as_object_mut() {
                    fields.remove(name);
                }
                ctx.upstream.set_body(&body, None)
            }
            Self::Form(mut fields) => {
                fields.remove(name.as_bytes());
                ctx.upstream.set_raw_body(query::serialize(&fields));
                Ok(())
            }
            Self::Multipart(mut fields) => {
                fields.retain(|(k, _)| k != name);
                ctx.upstream.set_multipart_fields(fields, None)
            }
        }
    }
}

impl KeyAuth {
    /// `kong.request.get_headers()[name]`: exact (lowercased) name first,
    /// then the `__index` fallback that maps `_` to `-`.
    fn header(ctx: &HttpCtx, name: &str) -> Found {
        let headers = &ctx.request.headers;
        let limit = ctx.limits.request_headers;
        let lookup = |n: &str| {
            // A key must be visible in the limited view, but a duplicate
            // anywhere in the original headers still invalidates it.
            if headers.len() > limit && !headers.iter().take(limit).any(|(key, _)| key == n) {
                return Found::Missing;
            }
            let mut values = headers.get_all(n).iter();
            match (values.next(), values.next()) {
                (None, _) => Found::Missing,
                (Some(v), None) => std::str::from_utf8(v.as_bytes())
                    .map_or(Found::Invalid, |s| Found::One(s.to_owned())),
                (Some(_), Some(_)) => Found::Many,
            }
        };
        match lookup(name) {
            Found::Missing if name.contains('_') => lookup(&name.replace('_', "-")),
            found => found,
        }
    }

    /// `kong.request.get_query()[name]`. An argument without `=` is the
    /// boolean `true` in Lua, which the handler skips.
    fn query(ctx: &HttpCtx, name: &str) -> Found {
        let Some(q) = ctx.request.raw_query.as_deref() else {
            return Found::Missing;
        };
        let mut found = Found::Missing;
        let mut count = 0;
        for (index, pair) in q.split('&').filter(|p| !p.is_empty()).enumerate() {
            let (k, v) = match pair.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (pair, None),
            };
            if decode(k.as_bytes()) != name.as_bytes() {
                continue;
            }
            if index >= ctx.limits.query && count == 0 {
                break;
            }
            count += 1;
            found = match v {
                Some(v) => {
                    String::from_utf8(decode(v.as_bytes())).map_or(Found::Invalid, Found::One)
                }
                None => Found::Flag,
            };
        }
        if count > 1 { Found::Many } else { found }
    }

    fn unauthorized(&self, msg: &str) -> Flow {
        Flow::Exit(
            LocalResponse::error(StatusCode::UNAUTHORIZED, Some(msg))
                .with_header(WWW_AUTHENTICATE, self.www_authenticate.clone()),
        )
    }

    /// `do_authentication`: `Ok(None)` on success, `Ok(Some(exit))` on an
    /// authentication failure.
    async fn authenticate(&self, ctx: &mut HttpCtx) -> PdkResult<Option<Flow>> {
        let mut key = None;
        let body = if self.key_in_body {
            Body::read(ctx).await
        } else {
            None
        };
        for name in &self.key_names {
            let mut v = Found::Missing;
            if self.key_in_header {
                v = Self::header(ctx, name);
            }
            if matches!(v, Found::Missing) && self.key_in_query {
                v = Self::query(ctx, name);
            }
            if matches!(v, Found::Missing)
                && let Some(body) = &body
            {
                v = body.lookup(name);
            }
            match v {
                Found::One(s) => {
                    if self.hide_credentials
                        && let Some(body) = body
                    {
                        body.hide(ctx, name)?;
                    }
                    key = Some(s);
                    break;
                }
                Found::Invalid => return Ok(Some(self.unauthorized(ERR_INVALID_AUTH_CRED))),
                Found::Many => return Ok(Some(self.unauthorized(ERR_DUPLICATE_API_KEY))),
                Found::Missing | Found::Flag => {}
            }
        }
        let Some(key) = key.filter(|k| !k.is_empty()) else {
            return Ok(Some(self.unauthorized(ERR_NO_API_KEY)));
        };
        let Some(cred) = ctx.entities().select_by("keyauth_credentials", "key", &key) else {
            return Ok(Some(self.unauthorized(ERR_INVALID_AUTH_CRED)));
        };
        let consumer_id = cred
            .get("consumer")
            .and_then(|c| c.get("id"))
            .and_then(Value::as_str)
            .ok_or_else(|| PdkError::Internal("key-auth credential without consumer".into()))?;
        let consumer = ctx
            .entities()
            .select("consumers", consumer_id)
            .map(|c| to_consumer(&c));
        let identifier = cred["id"].as_str().unwrap_or_default();
        let credential = Credential {
            id: identifier.to_owned(),
            consumer_id: Some(consumer_id.to_owned()),
        };
        set_consumer(ctx, consumer, Some((credential, identifier)));
        Ok(None)
    }
}

#[async_trait]
impl PluginInstance for KeyAuth {
    fn instrumented_phases(&self) -> kyorux_pdk::InstrumentedPhases {
        kyorux_pdk::InstrumentedPhases {
            access: true,
            header_filter: false,
        }
    }

    fn needs_request_body(&self) -> bool {
        self.key_in_body
    }

    async fn access(&self, ctx: &mut HttpCtx) -> PdkResult<Flow> {
        if !self.run_on_preflight && ctx.request.method == Method::OPTIONS {
            return Ok(Flow::Continue);
        }
        // Authenticate against the original request. Scrub all configured
        // locations even if another key wins or we accept an anonymous client.
        if self.hide_credentials {
            let log = ctx.shared.get_or_insert_default::<LogFields>();
            log.private_query.extend_from_slice(&self.key_names);
            log.private_headers.extend_from_slice(&self.hidden_headers);
            for name in &self.hidden_headers {
                ctx.upstream.headers.remove(name);
                ctx.upstream.header_name_overrides.remove(name);
            }
            for name in &self.key_names {
                ctx.upstream.clear_query_arg(name);
            }
        }
        let Some(anonymous) = &self.anonymous else {
            // Logical AND: a failure ends the request.
            return Ok(self.authenticate(ctx).await?.unwrap_or(Flow::Continue));
        };
        // Logical OR: already authenticated by another plugin, or fall back
        // to the anonymous consumer.
        if ctx.client.is_authenticated() {
            return Ok(Flow::Continue);
        }
        if self.authenticate(ctx).await?.is_none() {
            return Ok(Flow::Continue);
        }
        Ok(set_anonymous(ctx, anonymous))
    }
}

#[cfg(test)]
mod tests;
