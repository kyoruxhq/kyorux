//! Native JWT access handler from kong/plugins/jwt/handler.lua and schema.lua.

pub(crate) mod token;

use std::borrow::Cow;
use std::collections::HashSet;
use std::sync::{Arc, LazyLock};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use http::{HeaderValue, Method, StatusCode, header};
use kyorux_pdk::schema::{ConfigReader, ERR_REQUIRED};
use kyorux_pdk::{
    ConfigError, Credential, DefaultsProfile, Flow, HttpCtx, LocalResponse, PdkResult,
    PluginFactory, PluginInstance, PluginScope,
};
use regex::bytes::Regex;
use serde_json::{Value, json};

use crate::auth::{set_anonymous, set_consumer, to_consumer};
use token::Token;

static BEARER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?-u:\s*[Bb]earer\s+(.+))").expect("fixed bearer pattern"));

/// The original JWT of a successfully authenticated request in `HttpCtx::shared`.
#[derive(Clone)]
pub struct AuthenticatedJwtToken(pub Vec<u8>);

pub struct JwtFactory {
    defaults: DefaultsProfile,
}

impl JwtFactory {
    pub fn new(defaults: DefaultsProfile) -> Self {
        Self { defaults }
    }
}

impl PluginFactory for JwtFactory {
    fn name(&self) -> &'static str {
        "jwt"
    }

    fn priority(&self) -> i32 {
        1450
    }

    fn version(&self) -> &'static str {
        crate::KONG_VERSION
    }

    fn no_consumer(&self) -> bool {
        true
    }

    fn build(
        &self,
        config: &Value,
        _scope: PluginScope,
    ) -> Result<Arc<dyn PluginInstance>, Vec<ConfigError>> {
        let d = self.defaults;
        let mut r = ConfigReader::new(config);
        let uri_param_names =
            string_set(&mut r, "uri_param_names", d.pick(&[], &["jwt"]), nonempty);
        let cookie_names = string_set(&mut r, "cookie_names", &[], nonempty);
        let header_names = string_set(&mut r, "header_names", &["authorization"], nonempty);
        let claims =
            string_set(
                &mut r,
                "claims_to_verify",
                d.pick(&["exp"], &[]),
                |claim| match claim {
                    "exp" | "nbf" => Ok(()),
                    _ => Err("expected one of: exp, nbf".into()),
                },
            );
        let maximum_expiration = r.opt_number("maximum_expiration").unwrap_or(0.0);
        if !(0.0..=31_536_000.0).contains(&maximum_expiration) {
            r.error(
                "maximum_expiration",
                "value should be between 0 and 31536000",
            );
        } else if maximum_expiration > 0.0 && !claims.contains("exp") {
            r.error("claims_to_verify", "expected to contain: exp");
        }
        let key_claim_name = r.string("key_claim_name", "iss");
        let anonymous = r.opt_string("anonymous");
        let realm = r.opt_string("realm");
        for (field, value) in [
            ("key_claim_name", Some(key_claim_name.as_str())),
            ("anonymous", anonymous.as_deref()),
            ("realm", realm.as_deref()),
        ] {
            if let Some(value) = value
                && let Err(message) = nonempty(value)
            {
                r.error(field, message);
            }
        }
        for field in ["secret_is_base64", "run_on_preflight"] {
            if r.value(field).is_some_and(Value::is_null) {
                r.error(field, ERR_REQUIRED);
            }
        }
        let secret_is_base64 = r.bool("secret_is_base64", Some(false)).unwrap_or_default();
        let run_on_preflight = r.bool("run_on_preflight", Some(true)).unwrap_or_default();
        let challenge = realm.map_or_else(
            || "Bearer".into(),
            |realm| format!("Bearer realm=\"{realm}\""),
        );
        let invalid = if challenge == "Bearer" { " " } else { ", " };
        let invalid_challenge =
            HeaderValue::from_str(&format!("{challenge}{invalid}error=\"invalid_token\""));
        let challenge = HeaderValue::from_str(&challenge);
        if challenge.is_err() || invalid_challenge.is_err() {
            r.error("realm", "invalid characters for a header value");
        }
        r.finish()?;
        Ok(Arc::new(Jwt {
            uri_param_names,
            cookie_names,
            header_names,
            key_claim_name,
            secret_is_base64,
            verify_exp: claims.contains("exp"),
            verify_nbf: claims.contains("nbf"),
            anonymous,
            run_on_preflight,
            maximum_expiration,
            challenge: challenge.expect("validated challenge"),
            invalid_challenge: invalid_challenge.expect("validated challenge"),
        }))
    }
}

fn nonempty(value: &str) -> Result<(), String> {
    if value.is_empty() {
        Err("length must be at least 1".into())
    } else {
        Ok(())
    }
}

fn string_set(
    r: &mut ConfigReader<'_>,
    field: &'static str,
    default: &[&str],
    validate: impl Fn(&str) -> Result<(), String>,
) -> HashSet<String> {
    match r.value(field) {
        Some(Value::Null) => HashSet::new(),
        Some(Value::Object(map)) if map.is_empty() => HashSet::new(),
        _ => r
            .string_array(field, Some(default), validate)
            .into_iter()
            .collect(),
    }
}

struct Jwt {
    uri_param_names: HashSet<String>,
    cookie_names: HashSet<String>,
    header_names: HashSet<String>,
    key_claim_name: String,
    secret_is_base64: bool,
    verify_exp: bool,
    verify_nbf: bool,
    anonymous: Option<String>,
    run_on_preflight: bool,
    maximum_expiration: f64,
    challenge: HeaderValue,
    invalid_challenge: HeaderValue,
}

enum Failure {
    Missing,
    Invalid(Value),
    ConsumerMissing(String),
}

impl Failure {
    fn message(message: impl Into<String>) -> Self {
        Self::Invalid(json!({"message": message.into()}))
    }

    fn response(self, config: &Jwt) -> LocalResponse {
        let status = StatusCode::UNAUTHORIZED;
        match self {
            Self::Missing => LocalResponse::message(status, "Unauthorized")
                .with_header(header::WWW_AUTHENTICATE, config.challenge.clone()),
            Self::Invalid(body) => LocalResponse::json(status, &body)
                .with_header(header::WWW_AUTHENTICATE, config.invalid_challenge.clone()),
            Self::ConsumerMissing(message) => LocalResponse::message(status, &message),
        }
    }
}

impl Jwt {
    fn retrieve_token<'a>(&self, ctx: &'a HttpCtx) -> Result<Cow<'a, [u8]>, Failure> {
        // A bare query argument is the Lua boolean true, distinct from any string.
        let request = &ctx.request;
        let mut tokens = HashSet::new();
        if !self.uri_param_names.is_empty()
            && let Some(query) = &request.raw_query
        {
            for pair in query
                .split('&')
                .filter(|pair| !pair.is_empty())
                .take(ctx.limits.query)
            {
                let Some((key, value)) = form_urlencoded::parse(pair.as_bytes()).next() else {
                    continue;
                };
                if !key.is_empty() && self.uri_param_names.contains(key.as_ref()) {
                    if !pair.contains('=') {
                        tokens.insert(None);
                    } else if !value.is_empty() {
                        tokens.insert(Some(Cow::Owned(value.into_owned().into_bytes())));
                    }
                }
            }
        }
        for name in &self.cookie_names {
            if let Some(value) = request
                .headers
                .get_all(header::COOKIE)
                .iter()
                .find_map(|value| cookie(value.as_bytes(), name.as_bytes()))
                && !value.is_empty()
            {
                tokens.insert(Some(Cow::Borrowed(value)));
            }
        }
        let visible = ctx.request_headers();
        for name in &self.header_names {
            if !visible.contains_key(name)
                && !(name.contains('_') && visible.contains_key(name.replace('_', "-")))
            {
                continue;
            }
            let value = request.headers.get(name).or_else(|| {
                if name.contains('_') {
                    request.headers.get(name.replace('_', "-"))
                } else {
                    None
                }
            });
            if let Some(value) = value
                && let Some(token) = BEARER.captures(value.as_bytes()).and_then(|m| m.get(1))
            {
                tokens.insert(Some(Cow::Borrowed(token.as_bytes())));
            }
        }
        if tokens.len() > 1 {
            return Err(Failure::message("Multiple tokens provided"));
        }
        match tokens.into_iter().next() {
            None => Err(Failure::Missing),
            Some(None) => Err(Failure::message("Unrecognizable token")),
            Some(Some(value)) => Ok(value),
        }
    }

    fn authenticate(&self, ctx: &mut HttpCtx) -> Result<(), Failure> {
        let raw_token = self.retrieve_token(ctx)?;
        let token = Token::parse(&raw_token)
            .map_err(|error| Failure::message(format!("Bad token; {error}")))?;
        let claim = &self.key_claim_name;
        let key = token
            .claims
            .get(claim)
            .filter(|value| **value != Value::Bool(false))
            .or_else(|| token.header.get(claim))
            .filter(|value| **value != Value::Bool(false))
            .ok_or_else(|| Failure::message(format!("No mandatory '{claim}' in claims")))?;
        let key = key
            .as_str()
            .filter(|key| !key.is_empty())
            .ok_or_else(|| Failure::message(format!("Invalid '{claim}' in claims")))?;

        let credential = ctx
            .entities()
            .select_by("jwt_secrets", "key", key)
            .ok_or_else(|| Failure::message(format!("No credentials found for given '{claim}'")))?;
        if token.header["alg"].as_str() != Some(credential["algorithm"].as_str().unwrap_or("HS256"))
        {
            return Err(Failure::message("Invalid algorithm"));
        }
        token
            .verify(&credential, self.secret_is_base64)
            .map_err(Failure::message)?;

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        token
            .verify_claims(
                self.verify_exp,
                self.verify_nbf,
                self.maximum_expiration,
                now as f64,
            )
            .map_err(Failure::Invalid)?;

        let consumer_id = credential["consumer"]["id"].as_str().unwrap_or_default();
        let consumer = ctx
            .entities()
            .select("consumers", consumer_id)
            .ok_or_else(|| {
                Failure::ConsumerMissing(format!("Could not find consumer for '{claim}={key}'"))
            })?;
        let credential = Credential {
            id: credential["id"].as_str().unwrap_or_default().into(),
            consumer_id: Some(consumer_id.to_owned()),
        };
        let raw_token = raw_token.into_owned();
        set_consumer(ctx, Some(to_consumer(&consumer)), Some((credential, key)));
        ctx.shared.insert(AuthenticatedJwtToken(raw_token));
        Ok(())
    }
}

// nginx's cookie variable uses the first match, ASCII case-insensitive, and
// keeps the value's trailing spaces and any quotes.
fn cookie<'a>(header: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    fn skip_spaces(bytes: &[u8]) -> &[u8] {
        &bytes[bytes.iter().take_while(|&&byte| byte == b' ').count()..]
    }

    for (index, pair) in header.split(|&byte| byte == b';').enumerate() {
        let pair = if index == 0 { pair } else { skip_spaces(pair) };
        if let Some((prefix, remaining)) = pair.split_at_checked(name.len())
            && prefix.eq_ignore_ascii_case(name)
            && let Some(value) = skip_spaces(remaining).strip_prefix(b"=")
        {
            return Some(skip_spaces(value));
        }
    }
    None
}

#[async_trait]
impl PluginInstance for Jwt {
    fn instrumented_phases(&self) -> kyorux_pdk::InstrumentedPhases {
        kyorux_pdk::InstrumentedPhases {
            access: true,
            header_filter: false,
        }
    }

    async fn access(&self, ctx: &mut HttpCtx) -> PdkResult<Flow> {
        if !self.run_on_preflight && ctx.request.method == Method::OPTIONS
            || self.anonymous.is_some() && ctx.client.is_authenticated()
        {
            return Ok(Flow::Continue);
        }
        let Err(failure) = self.authenticate(ctx) else {
            return Ok(Flow::Continue);
        };
        let Some(anonymous) = &self.anonymous else {
            return Ok(Flow::Exit(failure.response(self)));
        };
        let flow = set_anonymous(ctx, anonymous);
        if matches!(flow, Flow::Continue) {
            ctx.shared.remove::<AuthenticatedJwtToken>();
        }
        Ok(flow)
    }
}

#[cfg(test)]
mod tests;
