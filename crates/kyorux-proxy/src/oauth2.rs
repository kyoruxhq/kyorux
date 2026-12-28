mod declarative;
mod grants;

use std::sync::Arc;

use http::{HeaderName, HeaderValue, Method, StatusCode, header};
use kyorux_pdk::schema::ConfigReader;
use kyorux_pdk::{
    ConfigError, Credential, DefaultsProfile, Flow, HttpCtx, InstrumentedPhases, LocalResponse,
    LogFields, PdkError, PdkResult, PluginFactory, PluginInstance, PluginScope, PluginSupport,
};
use kyorux_plugins::{auth, escape_header_value};
use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::postgres::OAuth2Store;

const NAME: &str = "oauth2";
const INVALID_TOKEN: &str = "The access token is invalid or has expired";
const FORM: &str = "application/x-www-form-urlencoded";
const AUTHENTICATED_SCOPE: HeaderName = HeaderName::from_static("x-authenticated-scope");
const AUTHENTICATED_USERID: HeaderName = HeaderName::from_static("x-authenticated-userid");

pub(crate) struct Factory {
    pub defaults: DefaultsProfile,
    pub store: Option<Arc<OAuth2Store>>,
}

impl PluginFactory for Factory {
    fn name(&self) -> &'static str {
        NAME
    }

    fn priority(&self) -> i32 {
        1400
    }

    fn version(&self) -> &'static str {
        "3.9.4"
    }

    fn no_consumer(&self) -> bool {
        true
    }

    fn build(
        &self,
        config: &Value,
        _scope: PluginScope,
    ) -> Result<Arc<dyn PluginInstance>, Vec<ConfigError>> {
        Instance::build(config, self.defaults, Uuid::nil(), None)
    }

    fn build_for_revision(
        &self,
        config: &Value,
        _scope: PluginScope,
        plugin_id: &str,
        _protocols: &[&str],
    ) -> Result<PluginSupport, Vec<ConfigError>> {
        let id = Uuid::parse_str(plugin_id)
            .map_err(|_| vec![ConfigError::new("id", "expected a valid UUID")])?;
        Instance::build(config, self.defaults, id, self.store.clone()).map(PluginSupport::Native)
    }
}

#[derive(Clone)]
pub(crate) struct TrustedClient;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Pkce {
    None,
    Lax,
    Strict,
}

struct Config {
    authorize: bool,
    implicit: bool,
    client_credentials: bool,
    password: bool,
    scopes: Option<Vec<String>>,
    mandatory_scope: bool,
    hide: bool,
    allow_terminated: bool,
    global: bool,
    anonymous: Option<String>,
    header: Option<String>,
    realm: Option<String>,
    expiration: f64,
    refresh_ttl: f64,
    reuse_refresh: bool,
    pkce: Pkce,
    provision_key: String,
}

impl Config {
    fn parse(config: &Value, defaults: DefaultsProfile) -> Result<Self, Vec<ConfigError>> {
        let mut reader = ConfigReader::new(config);
        for field in [
            "mandatory_scope",
            "provision_key",
            "token_expiration",
            "enable_authorization_code",
            "enable_implicit_grant",
            "enable_client_credentials",
            "enable_password_grant",
            "hide_credentials",
            "accept_http_if_already_terminated",
            "global_credentials",
            "refresh_token_ttl",
            "reuse_refresh_token",
        ] {
            if config.get(field).is_some_and(Value::is_null) {
                reader.error(field, "required field missing");
            }
        }
        let authorize = reader
            .bool("enable_authorization_code", None)
            .unwrap_or(false);
        let implicit = reader.bool("enable_implicit_grant", None).unwrap_or(false);
        let client_credentials = reader
            .bool("enable_client_credentials", None)
            .unwrap_or(false);
        let password = reader.bool("enable_password_grant", None).unwrap_or(false);
        let mandatory_scope = reader.bool("mandatory_scope", None).unwrap_or(false);
        let has_scopes = !config["scopes"].is_null();
        let scopes = if config["scopes"].as_object().is_some_and(Map::is_empty) {
            reader.value("scopes");
            Vec::new()
        } else {
            reader.string_array("scopes", (!mandatory_scope).then_some(&[]), |scope| {
                if scope.is_empty() {
                    Err("length must be at least 1".into())
                } else {
                    Ok(())
                }
            })
        };
        if mandatory_scope && !has_scopes {
            reader.error(
                "@entity[0]",
                "failed conditional validation given value of field 'mandatory_scope'",
            );
        }
        let ttl = reader
            .opt_number("refresh_token_ttl")
            .unwrap_or(1_209_600.0);
        if !(0.0..=100_000_000.0).contains(&ttl) {
            reader.error(
                "refresh_token_ttl",
                "value should be between 0 and 100000000",
            );
        }
        let pkce = match reader.string("pkce", "lax").as_str() {
            "none" => Pkce::None,
            "strict" => Pkce::Strict,
            "lax" => Pkce::Lax,
            _ => {
                reader.error("pkce", "expected one of: none, lax, strict");
                Pkce::Lax
            }
        };
        let hide = defaults.pick(true, false);
        let mut parsed = Self {
            authorize,
            implicit,
            client_credentials,
            password,
            scopes: has_scopes.then_some(scopes),
            mandatory_scope,
            hide: reader.bool("hide_credentials", Some(hide)).unwrap_or(hide),
            allow_terminated: reader
                .bool("accept_http_if_already_terminated", None)
                .unwrap_or(false),
            global: reader.bool("global_credentials", None).unwrap_or(false),
            anonymous: nonempty(&mut reader, "anonymous"),
            header: nonempty(&mut reader, "auth_header_name").or_else(|| {
                (!config.get("auth_header_name").is_some_and(Value::is_null))
                    .then(|| "authorization".into())
            }),
            realm: nonempty(&mut reader, "realm"),
            expiration: reader.opt_number("token_expiration").unwrap_or(7200.0),
            refresh_ttl: ttl,
            reuse_refresh: reader.bool("reuse_refresh_token", None).unwrap_or(false),
            pkce,
            provision_key: nonempty(&mut reader, "provision_key").unwrap_or_default(),
        };
        reader.finish()?;
        if !(authorize || implicit || client_credentials || password) {
            return Err(vec![ConfigError::new(
                "config",
                "at least one of these fields must be true: enable_authorization_code, enable_implicit_grant, enable_client_credentials, enable_password_grant",
            )]);
        }
        if parsed.provision_key.is_empty() {
            parsed.provision_key = kyorux_config::random_string().map_err(|_| {
                vec![ConfigError::new(
                    "config.provision_key",
                    "cannot generate a random value",
                )]
            })?;
        }
        Ok(parsed)
    }

    fn auth_header(&self) -> PdkResult<&str> {
        self.header
            .as_deref()
            .ok_or_else(|| PdkError::Internal("OAuth2 auth_header_name is null".into()))
    }
}

fn nonempty(reader: &mut ConfigReader<'_>, name: &'static str) -> Option<String> {
    let value = reader.opt_string(name);
    if value.as_deref() == Some("") {
        reader.error(name, "length must be at least 1");
    }
    value
}

struct Instance {
    config: Config,
    id: Uuid,
    store: Option<Arc<OAuth2Store>>,
}

impl Instance {
    fn build(
        config: &Value,
        defaults: DefaultsProfile,
        id: Uuid,
        store: Option<Arc<OAuth2Store>>,
    ) -> Result<Arc<dyn PluginInstance>, Vec<ConfigError>> {
        Ok(Arc::new(Self {
            config: Config::parse(config, defaults)?,
            id,
            store,
        }))
    }

    fn https(&self, ctx: &HttpCtx) -> Result<(), OAuthError> {
        if ctx.request.scheme == "https" {
            return Ok(());
        }
        if self.config.allow_terminated && ctx.shared.get::<TrustedClient>().is_some() {
            let mut values = ctx.request.headers.get_all("x-forwarded-proto").iter();
            if let Some(proto) = values.next() {
                if values.next().is_some() || proto.as_bytes().contains(&b',') {
                    return Err(OAuthError::new(
                        "access_denied",
                        "Only one X-Forwarded-Proto header allowed",
                    ));
                }
                if proto.as_bytes().eq_ignore_ascii_case(b"https") {
                    return Ok(());
                }
            }
        }
        Err(OAuthError::new("access_denied", "You must use HTTPS"))
    }

    fn bearer_error(
        &self,
        status: StatusCode,
        error: OAuthError,
        challenge: Option<OAuthError>,
    ) -> Flow {
        let mut params = Vec::new();
        if let Some(realm) = &self.config.realm {
            params.push(format!("realm=\"{realm}\""));
        }
        if let Some(challenge) = challenge {
            params.push(format!("error=\"{}\"", challenge.code));
            params.push(format!("error_description=\"{}\"", challenge.description));
        }
        let mut authenticate = String::from("Bearer");
        if !params.is_empty() {
            authenticate.push(' ');
            authenticate.push_str(&params.join(", "));
        }
        Flow::Exit(
            LocalResponse::json(status, &error.body())
                .with_header(header::WWW_AUTHENTICATE, escape_header_value(&authenticate)),
        )
    }

    async fn authenticate(&self, ctx: &mut HttpCtx) -> PdkResult<Flow> {
        if self.config.anonymous.is_some() && ctx.client.is_authenticated() {
            clear_identity(ctx);
            return Ok(Flow::Continue);
        }
        let Some(access) = self
            .access_token(ctx)
            .await?
            .filter(|value| !value.is_empty())
        else {
            return Ok(self.failed_auth(
                ctx,
                OAuthError::new("invalid_request", "The access token is missing"),
                false,
            ));
        };
        let token = match &self.store {
            Some(store) => store.access_token(&access).await.map_err(database_error)?,
            None => declarative::token(ctx, &access),
        };
        let invalid = || OAuthError::new("invalid_token", INVALID_TOKEN);
        let Some(token) = token.filter(|token| secure_eq(&token.access, &access)) else {
            return Ok(self.failed_auth(ctx, invalid(), true));
        };
        if token.service.is_none() && !self.config.global {
            return Ok(self.bearer_error(
                StatusCode::UNAUTHORIZED,
                OAuthError::new("invalid_token", "The access token is global, but the current plugin is configured without 'global_credentials'"),
                Some(invalid()),
            ));
        }
        if token.expired || token.service.is_some_and(|id| Some(id) != service_id(ctx)) {
            return Ok(self.failed_auth(ctx, invalid(), true));
        }
        let credential = Credential {
            id: token.credential.to_string(),
            consumer_id: Some(token.consumer.id.clone()),
        };
        auth::set_consumer(
            ctx,
            Some(token.consumer),
            Some((credential, &token.client_id)),
        );
        clear_identity(ctx);
        for (name, value) in [
            (AUTHENTICATED_SCOPE, token.scope.as_deref()),
            (AUTHENTICATED_USERID, token.user.as_deref()),
        ] {
            if let Some(value) = value {
                ctx.upstream.set_header(name, escape_header_value(value));
            }
        }
        ctx.shared.insert(auth::OAuth2Identity {
            user: token.user,
            scope: token.scope,
        });
        Ok(Flow::Continue)
    }

    fn failed_auth(&self, ctx: &mut HttpCtx, error: OAuthError, with_challenge: bool) -> Flow {
        if let Some(anonymous) = &self.config.anonymous {
            clear_identity(ctx);
            return auth::set_anonymous(ctx, anonymous);
        }
        let challenge = with_challenge.then(|| error.clone());
        self.bearer_error(StatusCode::UNAUTHORIZED, error, challenge)
    }

    async fn access_token(&self, ctx: &mut HttpCtx) -> PdkResult<Option<String>> {
        let header = self.config.auth_header()?;
        let mut parsed_header = false;
        let token = if let Some(value) = request_header(ctx, header) {
            let bearer = parse_bearer(value);
            parsed_header = bearer.is_some();
            Some(bearer.unwrap_or(value).to_owned())
        } else {
            parameters(ctx)
                .await
                .get("access_token")
                .and_then(Value::as_str)
                .map(str::to_owned)
        };
        if self.config.hide && token.is_some() {
            if parsed_header {
                ctx.upstream.clear_header(header);
                ctx.upstream.clear_header(&header.replace('_', "-"));
            } else {
                let mut query = request_query(ctx);
                query.remove("access_token");
                let query = kyorux_pdk::body::encode_form(&query)?;
                ctx.upstream.raw_query = (!query.is_empty()).then_some(query);
                if ctx.request.method != Method::GET
                    && ctx
                        .request
                        .get_header("content-type")
                        .is_some_and(|value| value.contains(FORM))
                {
                    let mut body = body_args(ctx).await;
                    body.remove("access_token");
                    ctx.upstream.set_body(&Value::Object(body), None)?;
                }
            }
        }
        Ok(token)
    }
}

#[derive(Clone, Copy)]
enum Endpoint {
    Token,
    Authorize,
}

fn endpoint(path: &str) -> Option<Endpoint> {
    let path = kyorux_router::normalize_path(path)?;
    let path = path.trim_end_matches('/');
    if path.ends_with("/oauth2/token") {
        Some(Endpoint::Token)
    } else if path.ends_with("/oauth2/authorize") {
        Some(Endpoint::Authorize)
    } else {
        None
    }
}

#[async_trait::async_trait]
impl PluginInstance for Instance {
    fn instrumented_phases(&self) -> InstrumentedPhases {
        InstrumentedPhases {
            access: true,
            header_filter: false,
        }
    }

    fn needs_request_body_for(&self, ctx: &HttpCtx) -> bool {
        if endpoint(&ctx.request.path).is_some() {
            return ctx.request.method == Method::POST;
        }
        if self.config.anonymous.is_some() && ctx.client.is_authenticated() {
            return false;
        }
        let Some(header) = &self.config.header else {
            return false;
        };
        match request_header(ctx, header) {
            None => has_body_parameters(ctx) || form_to_hide(ctx),
            Some(value) => self.config.hide && parse_bearer(value).is_none() && form_to_hide(ctx),
        }
    }

    async fn access(&self, ctx: &mut HttpCtx) -> PdkResult<Flow> {
        protect_log(
            ctx,
            self.config.header.as_deref().unwrap_or("authorization"),
        );
        if let Some(endpoint) = endpoint(&ctx.request.path) {
            if ctx.request.method != Method::POST {
                let name = match endpoint {
                    Endpoint::Token => "token",
                    Endpoint::Authorize => "authorization",
                };
                let error = OAuthError::new(
                    "invalid_method",
                    format!(
                        "The HTTP method {} is invalid for the {name} endpoint",
                        ctx.request.method
                    ),
                );
                return Ok(self.bearer_error(
                    StatusCode::METHOD_NOT_ALLOWED,
                    error.clone(),
                    Some(error),
                ));
            }
            return self.endpoint(ctx, endpoint).await;
        }
        self.authenticate(ctx).await
    }
}

fn parse_bearer(value: &str) -> Option<&str> {
    let mut words = value.split_ascii_whitespace();
    match (words.next(), words.next(), words.next()) {
        (Some(scheme), Some(token), None)
            if scheme.eq_ignore_ascii_case("bearer") || scheme.eq_ignore_ascii_case("token") =>
        {
            Some(token)
        }
        _ => None,
    }
}

fn protect_log(ctx: &mut HttpCtx, header: &str) {
    if ctx.shared.get::<LogFields>().is_none() {
        ctx.shared.insert(LogFields::default());
    }
    let log = ctx
        .shared
        .get_mut::<LogFields>()
        .expect("OAuth2 log fields");
    for name in [header.to_owned(), header.replace('_', "-")] {
        if let Ok(name) = name.parse::<http::HeaderName>()
            && !log.private_headers.contains(&name)
        {
            log.private_headers.push(name);
        }
    }
    log.private_query.extend(
        [
            "access_token",
            "refresh_token",
            "client_secret",
            "provision_key",
            "code",
            "code_verifier",
        ]
        .map(str::to_owned),
    );
}

fn form_to_hide(ctx: &HttpCtx) -> bool {
    ctx.request.method != Method::GET
        && ctx
            .request
            .get_header("content-type")
            .is_some_and(|value| value.contains(FORM))
}

fn has_body_parameters(ctx: &HttpCtx) -> bool {
    matches!(
        ctx.request.method,
        Method::POST | Method::PUT | Method::PATCH
    )
}

fn request_query(ctx: &HttpCtx) -> Map<String, Value> {
    let Value::Object(args) = kyorux_pdk::body::arguments(
        ctx.request.raw_query.as_deref().unwrap_or("").as_bytes(),
        ctx.limits.query,
    ) else {
        unreachable!("query arguments are an object");
    };
    args
}

async fn body_args(ctx: &HttpCtx) -> Map<String, Value> {
    let mime = ctx.request.get_header("content-type");
    if let Ok((Value::Object(args), _)) = ctx.get_body(mime, None, None).await {
        args
    } else {
        Map::new()
    }
}

async fn parameters(ctx: &HttpCtx) -> Map<String, Value> {
    let mut args = request_query(ctx);
    if has_body_parameters(ctx) {
        args.extend(body_args(ctx).await);
    }
    args
}

fn service_id(ctx: &HttpCtx) -> Option<Uuid> {
    ctx.route.as_ref()?.service_id.as_deref()?.parse().ok()
}

fn clear_identity(ctx: &mut HttpCtx) {
    ctx.upstream
        .clear_header_variants(&[AUTHENTICATED_SCOPE, AUTHENTICATED_USERID], false);
}

fn request_header<'a>(ctx: &'a HttpCtx, name: &str) -> Option<&'a str> {
    ctx.request.get_header(name).or_else(|| {
        name.contains('_')
            .then(|| ctx.request.get_header(&name.replace('_', "-")))
            .flatten()
    })
}

pub(crate) fn unix_seconds() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

fn secure_eq(left: &str, right: &str) -> bool {
    openssl::memcmp::eq(
        &openssl::sha::sha256(left.as_bytes()),
        &openssl::sha::sha256(right.as_bytes()),
    )
}

// A database diagnostic can contain bound secret material.
fn database_error(_: anyhow::Error) -> PdkError {
    PdkError::Internal("OAuth2 datastore operation failed".into())
}

#[derive(Clone)]
struct OAuthError {
    code: &'static str,
    description: String,
    basic: bool,
}

impl OAuthError {
    fn new(code: &'static str, description: impl Into<String>) -> Self {
        Self {
            code,
            description: description.into(),
            basic: false,
        }
    }

    fn invalid_client(basic: bool) -> Self {
        Self {
            basic,
            ..Self::new("invalid_client", "Invalid client authentication")
        }
    }

    fn body(&self) -> Value {
        json!({"error": self.code, "error_description": self.description})
    }
}

fn endpoint_response(status: StatusCode, body: Value, basic: bool) -> Flow {
    let mut response = LocalResponse::json(status, &body)
        .with_header(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))
        .with_header(header::PRAGMA, HeaderValue::from_static("no-cache"));
    if basic {
        response = response.with_header(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"OAuth2.0\""),
        );
    }
    Flow::Exit(response)
}
