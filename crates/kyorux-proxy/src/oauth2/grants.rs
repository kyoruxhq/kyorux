use base64::{
    Engine,
    engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD},
};
use http::StatusCode;
use serde_json::{Map, Value, json};
use uuid::Uuid;

use super::{
    Config, Endpoint, Flow, HttpCtx, Instance, OAuthError, PdkError, PdkResult, Pkce, auth,
    database_error, endpoint_response, parameters, request_header, secure_eq, service_id,
};
use crate::postgres::{AuthorizationCode, ClientApp, OAuth2Store, TokenGrant, TokenSource};

type Args = Map<String, Value>;

const INVALID_REDIRECT: &str =
    "Invalid redirect_uri that does not match with any redirect_uri created with the application";
const MISSING_USER: &str = "Missing authenticated_userid parameter";

enum ExchangeError {
    OAuth(OAuthError),
    Gateway(PdkError),
}

impl From<OAuthError> for ExchangeError {
    fn from(error: OAuthError) -> Self {
        Self::OAuth(error)
    }
}

impl From<PdkError> for ExchangeError {
    fn from(error: PdkError) -> Self {
        Self::Gateway(error)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Grant {
    Code,
    Refresh,
    ClientCredentials,
    Password,
    Unsupported,
}

impl Instance {
    pub(super) async fn endpoint(&self, ctx: &HttpCtx, endpoint: Endpoint) -> PdkResult<Flow> {
        let args = parameters(ctx).await;
        let (body, redirect) = match self.https(ctx) {
            Err(error) => (Err(error), None),
            Ok(()) => match endpoint {
                Endpoint::Authorize => self.authorize(ctx, &args).await?,
                Endpoint::Token => match self.exchange(ctx, &args).await {
                    Ok(body) => (Ok(body), None),
                    Err(ExchangeError::OAuth(error)) => (Err(error), None),
                    Err(ExchangeError::Gateway(error)) => return Err(error),
                },
            },
        };
        let (status, mut body, basic) = match body {
            Ok(body) => (StatusCode::OK, body, false),
            Err(error) => (
                if error.basic {
                    StatusCode::UNAUTHORIZED
                } else {
                    StatusCode::BAD_REQUEST
                },
                error.body(),
                error.basic,
            ),
        };
        if let Some(state) = args.get("state") {
            body["state"] = state.clone();
        }
        if let Some(redirect) = redirect {
            let implicit = body.get("access_token").is_some();
            body = json!({"redirect_uri": redirect_response(&redirect, &body, implicit)});
        }
        Ok(endpoint_response(status, body, basic))
    }

    async fn lookup_client(&self, ctx: &HttpCtx, id: Option<&str>) -> PdkResult<Option<ClientApp>> {
        let Some(id) = id.filter(|id| !id.is_empty() && !id.contains('\0')) else {
            return Ok(None);
        };
        if let Some(store) = &self.store {
            return store.client_app(id).await.map_err(database_error);
        }
        Ok(ctx
            .entities()
            .select_by("oauth2_credentials", "client_id", id)
            .and_then(|row| {
                Some(ClientApp {
                    id: row["id"].as_str()?.parse().ok()?,
                    secret: row["client_secret"].as_str().map(str::to_owned),
                    hashed: row["hash_secret"] == true,
                    public: row["client_type"] == "public",
                    redirects: row["redirect_uris"].as_array().map(|uris| {
                        uris.iter()
                            .filter_map(|uri| uri.as_str().map(str::to_owned))
                            .collect()
                    }),
                })
            }))
    }

    async fn authorize(
        &self,
        ctx: &HttpCtx,
        args: &Args,
    ) -> PdkResult<(Result<Value, OAuthError>, Option<String>)> {
        if !self.valid_provision_key(args) {
            return Ok((Err(provision_error()), None));
        }
        let Some(user) = user_id(args) else {
            return Ok((
                Err(OAuthError::new(
                    "invalid_authenticated_userid",
                    MISSING_USER,
                )),
                None,
            ));
        };
        let response_type = string(args, "response_type");
        let implicit = self.config.implicit && response_type == Some("token");
        let code = self.config.authorize && response_type == Some("code");
        let mut failure = (!(implicit || code))
            .then(|| OAuthError::new("unsupported_response_type", "Invalid response_type"));
        let scope = match self.config.scope(args) {
            Ok(scope) => scope,
            Err(error) => {
                failure = Some(error);
                None
            }
        };
        let client = self.lookup_client(ctx, string(args, "client_id")).await?;
        let mut redirect = None;
        if let Some(uris) = client.as_ref().and_then(|app| app.redirects.as_deref()) {
            match select_redirect(args, uris) {
                Ok(uri) => redirect = Some(uri.to_owned()),
                Err(error) => {
                    failure = Some(error);
                    redirect = uris.first().cloned();
                }
            }
        } else {
            failure = Some(OAuthError::invalid_client(false));
        }
        let challenge = match self.config.challenge(args, client.as_ref()) {
            Ok(challenge) => challenge,
            Err(error) => {
                failure = Some(error);
                None
            }
        };
        if let Some(error) = failure {
            return Ok((Err(error), redirect));
        }
        let client = client.expect("successful authorization has a client");
        let service = self.token_service(ctx);
        let body = if code {
            let generated =
                bound_code(&random()?, redirect.as_deref().expect("validated redirect"));
            self.database("oauth2_authorization_codes")?
                .authorize(&AuthorizationCode {
                    id: Uuid::new_v4(),
                    code: generated.clone(),
                    service,
                    credential: client.id,
                    plugin: Some(self.id),
                    user: Some(user.to_owned()),
                    scope,
                    challenge_method: challenge.as_ref().map(|_| "S256".into()),
                    challenge,
                })
                .await
                .map_err(database_error)?;
            json!({"code": generated})
        } else {
            let issue = Issue {
                client: client.id,
                service,
                user: Some(user),
                scope: scope.as_deref(),
                refresh: false,
                source: TokenSource::New,
            };
            self.issue(issue)
                .await?
                .expect("new token cannot be consumed")
        };
        Ok((Ok(body), redirect))
    }

    async fn exchange(&self, ctx: &HttpCtx, args: &Args) -> Result<Value, ExchangeError> {
        let grant = match string(args, "grant_type") {
            Some("authorization_code") => Grant::Code,
            Some("refresh_token") => Grant::Refresh,
            Some("client_credentials") if self.config.client_credentials => {
                Grant::ClientCredentials
            }
            Some("password") if self.config.password => Grant::Password,
            _ => Grant::Unsupported,
        };
        let (id, secret, basic) = client_auth(ctx, args, self.config.auth_header()?);
        let client = self.lookup_client(ctx, id.as_deref()).await?;
        let mut failure = (grant == Grant::Unsupported)
            .then(|| OAuthError::new("unsupported_grant_type", "Invalid grant_type"));
        // Kong skips redirect validation for the client_credentials spelling
        // even when that grant is disabled.
        if string(args, "grant_type") != Some("client_credentials") {
            if let Some(uris) = client
                .as_ref()
                .and_then(|client| client.redirects.as_deref())
            {
                if let Err(error) = select_redirect(args, uris) {
                    failure = Some(error);
                }
            } else {
                failure = Some(OAuthError::invalid_client(basic));
            }
        }
        if let Some(client) = &client {
            let malformed =
                !basic && present(args, "client_secret") && string(args, "client_secret").is_none();
            let error = if malformed && client.public {
                Some(OAuthError::new(
                    "invalid_request",
                    "client_secret is disallowed for public clients",
                ))
            } else if malformed {
                Some(OAuthError::invalid_client(false))
            } else {
                authenticate_client(client, secret, basic).await?
            };
            failure = error.or(failure);
        }
        if let Some(error) = failure {
            return Err(error.into());
        }
        if grant == Grant::ClientCredentials && client.as_ref().is_some_and(|app| app.public) {
            return Err(OAuthError::new(
                "unauthorized_client",
                "Client credentials grant requires a confidential client",
            )
            .into());
        }

        let service = self.token_service(ctx);
        let client = client.as_ref();
        match grant {
            Grant::Code => {
                self.exchange_code(ctx, args, client.expect("validated client"), service)
                    .await
            }
            Grant::Refresh => {
                self.exchange_refresh(ctx, args, client.expect("validated client"), service)
                    .await
            }
            Grant::Password | Grant::ClientCredentials => {
                let password = grant == Grant::Password;
                if (password || present(args, "authenticated_userid"))
                    && !self.valid_provision_key(args)
                {
                    return Err(provision_error().into());
                }
                let user = if password {
                    Some(user_id(args).ok_or_else(|| {
                        OAuthError::new("invalid_authenticated_userid", MISSING_USER)
                    })?)
                } else {
                    string(args, "authenticated_userid")
                };
                let client = client.ok_or_else(|| OAuthError::invalid_client(false))?;
                let scope = self.config.scope(args)?;
                let token = self
                    .issue(Issue {
                        client: client.id,
                        service,
                        user,
                        scope: scope.as_deref(),
                        refresh: password,
                        source: TokenSource::New,
                    })
                    .await?;
                Ok(token.expect("new token cannot be consumed"))
            }
            Grant::Unsupported => unreachable!("unsupported grant rejected above"),
        }
    }

    async fn exchange_code(
        &self,
        ctx: &HttpCtx,
        args: &Args,
        client: &ClientApp,
        service: Option<Uuid>,
    ) -> Result<Value, ExchangeError> {
        let invalid = || OAuthError::new("invalid_request", "Invalid code");
        let code = string(args, "code")
            .filter(|code| !code.is_empty() && !code.contains('\0'))
            .ok_or_else(invalid)?;
        let stored = if let Some(store) = &self.store {
            store.code(code).await.map_err(database_error)?
        } else {
            super::declarative::code(ctx, code)
        };
        let stored = stored
            .filter(|stored| {
                secure_eq(&stored.code, code)
                    && service.is_none_or(|id| Some(id) == stored.service)
                    && stored.credential == client.id
            })
            .ok_or_else(invalid)?;
        let uris = client.redirects.as_deref().unwrap_or_default();
        let redirect = select_redirect(args, uris)?;
        if !code_matches_redirect(&stored.code, redirect) {
            return Err(OAuthError::new("invalid_request", INVALID_REDIRECT).into());
        }
        if stored.challenge_method.is_some() || self.config.requires_pkce(client) {
            verify_pkce(args, stored.challenge.as_deref())?;
        }
        if self.config.global && stored.plugin.is_some_and(|id| id != self.id) {
            return Err(invalid().into());
        }
        let issued = self
            .issue(Issue {
                client: client.id,
                service,
                user: stored.user.as_deref(),
                scope: stored.scope.as_deref(),
                refresh: true,
                source: TokenSource::Code(&stored),
            })
            .await?;
        issued.ok_or_else(|| invalid().into())
    }

    async fn exchange_refresh(
        &self,
        ctx: &HttpCtx,
        args: &Args,
        client: &ClientApp,
        service: Option<Uuid>,
    ) -> Result<Value, ExchangeError> {
        let invalid = || OAuthError::new("invalid_request", "Invalid refresh_token");
        let refresh = string(args, "refresh_token")
            .filter(|refresh| !refresh.is_empty() && !refresh.contains('\0'))
            .ok_or_else(invalid)?;
        let stored = if let Some(store) = &self.store {
            store.refresh_token(refresh).await.map_err(database_error)?
        } else {
            super::declarative::refresh(ctx, refresh)
        };
        let stored = stored
            .filter(|stored| {
                secure_eq(&stored.refresh, refresh)
                    && service.is_none_or(|id| Some(id) == stored.service)
            })
            .ok_or_else(invalid)?;
        if stored.credential != client.id {
            return Err(OAuthError::invalid_client(false).into());
        }
        if stored.scope.as_deref().is_some_and(|scope| {
            scope
                .split_ascii_whitespace()
                .any(|scope| !self.config.has_scope(scope))
        }) {
            return Err(OAuthError::new("invalid_scope", "Scope mismatch").into());
        }
        let issued = self
            .issue(Issue {
                client: client.id,
                service,
                user: stored.user.as_deref(),
                scope: stored.scope.as_deref(),
                refresh: true,
                source: TokenSource::Refresh(&stored, self.config.reuse_refresh),
            })
            .await?;
        issued.ok_or_else(|| invalid().into())
    }

    async fn issue(&self, issue: Issue<'_>) -> PdkResult<Option<Value>> {
        if issue.user == Some("") {
            return Err(PdkError::Internal(
                "OAuth2 authenticated_userid cannot be empty".into(),
            ));
        }
        if issue.service.is_none() && !self.config.global {
            return Err(PdkError::Internal(
                "OAuth2 token issuance requires a routed service".into(),
            ));
        }
        let db = self.database("oauth2_tokens")?;
        let expiration = self.config.expiration;
        if expiration.fract() != 0.0
            || !(f64::from(i32::MIN)..=f64::from(i32::MAX)).contains(&expiration)
        {
            return Err(PdkError::Internal(
                "OAuth2 token expiration cannot be stored".into(),
            ));
        }
        let expires = expiration as i32;
        let access = random()?;
        let refresh = match issue.source {
            TokenSource::Refresh(old, true) => Some(old.refresh.clone()),
            _ if issue.refresh && expires > 0 => Some(random()?),
            _ => None,
        };
        if expires > 0 && self.config.refresh_ttl.fract() != 0.0 {
            return Err(PdkError::Internal(
                "OAuth2 refresh TTL must be an integer".into(),
            ));
        }
        let token = TokenGrant {
            service: issue.service,
            credential: issue.client,
            user: issue.user,
            scope: issue.scope,
            expires,
            ttl: (expires > 0 && self.config.refresh_ttl > 0.0)
                .then_some(self.config.refresh_ttl as i32),
            access: &access,
            refresh: refresh.as_deref(),
        };
        if !db
            .issue(token, issue.source)
            .await
            .map_err(database_error)?
        {
            return Ok(None);
        }
        let mut body = json!({"access_token": access, "token_type": "bearer"});
        if expires > 0 {
            body["expires_in"] = json!(expires);
        }
        if let Some(refresh) = refresh {
            body["refresh_token"] = json!(refresh);
        }
        Ok(Some(body))
    }

    fn database(&self, entity: &str) -> PdkResult<&OAuth2Store> {
        self.store.as_deref().ok_or_else(|| {
            PdkError::Internal(format!(
                "[off] cannot create '{entity}' entities when not using a database"
            ))
        })
    }

    fn token_service(&self, ctx: &HttpCtx) -> Option<Uuid> {
        if self.config.global {
            None
        } else {
            service_id(ctx)
        }
    }

    fn valid_provision_key(&self, args: &Args) -> bool {
        string(args, "provision_key").is_some_and(|key| secure_eq(key, &self.config.provision_key))
    }
}

struct Issue<'a> {
    client: Uuid,
    service: Option<Uuid>,
    user: Option<&'a str>,
    scope: Option<&'a str>,
    refresh: bool,
    source: TokenSource<'a>,
}

impl Config {
    fn requires_pkce(&self, client: &ClientApp) -> bool {
        self.pkce == Pkce::Strict || (client.public && self.pkce == Pkce::Lax)
    }

    fn challenge(
        &self,
        args: &Args,
        client: Option<&ClientApp>,
    ) -> Result<Option<String>, OAuthError> {
        let bad = |description| OAuthError::new("invalid_request", description);
        let method = present(args, "code_challenge_method");
        if !present(args, "code_challenge") {
            if method {
                return Err(bad(
                    "code_challenge is required when code_method is present",
                ));
            }
            if let Some(client) = client.filter(|client| self.requires_pkce(client)) {
                let kind = if client.public {
                    "public"
                } else {
                    "confidential"
                };
                return Err(OAuthError::new(
                    "invalid_request",
                    format!("code_challenge is required for {kind} clients"),
                ));
            }
            return Ok(None);
        }
        let challenge =
            string(args, "code_challenge").ok_or_else(|| bad("code_challenge is not a string"))?;
        if method && !matches!(string(args, "code_challenge_method"), Some("S256" | "s256")) {
            return Err(bad("code_challenge_method is not supported, must be S256"));
        }
        let standard = challenge.replace('-', "+").replace('_', "/");
        Ok(Some(auth::decode_base64(standard.as_bytes()).map_or_else(
            || challenge.to_owned(),
            |decoded| URL_SAFE_NO_PAD.encode(decoded),
        )))
    }

    fn scope(&self, args: &Args) -> Result<Option<String>, OAuthError> {
        if self.scopes.is_some() && args.contains_key("scope") {
            let scope = string(args, "scope")
                .ok_or_else(|| OAuthError::new("invalid_scope", "scope must be a string"))?;
            let mut selected = Vec::new();
            for scope in scope.split_ascii_whitespace() {
                if !self.has_scope(scope) {
                    return Err(OAuthError::new(
                        "invalid_scope",
                        format!("\"{scope}\" is an invalid scope"),
                    ));
                }
                selected.push(scope);
            }
            return Ok((!selected.is_empty()).then(|| selected.join(" ")));
        }
        if !present(args, "scope") && self.mandatory_scope {
            return Err(OAuthError::new("invalid_scope", "You must specify a scope"));
        }
        Ok(None)
    }

    fn has_scope(&self, scope: &str) -> bool {
        self.scopes
            .as_ref()
            .is_some_and(|scopes| scopes.iter().any(|item| item == scope))
    }
}

fn verify_pkce(args: &Args, challenge: Option<&str>) -> Result<(), OAuthError> {
    let bad = |description| OAuthError::new("invalid_request", description);
    if !present(args, "code_verifier") {
        return Err(bad(
            "code_verifier is required for PKCE authorization requests",
        ));
    }
    let verifier =
        string(args, "code_verifier").ok_or_else(|| bad("code_verifier is not a string"))?;
    if !(43..=128).contains(&verifier.len()) {
        return Err(bad("code_verifier must be between 43 and 128 characters"));
    }
    let derived = URL_SAFE_NO_PAD.encode(openssl::sha::sha256(verifier.as_bytes()));
    if !challenge.is_some_and(|challenge| secure_eq(challenge, &derived)) {
        return Err(OAuthError::new("invalid_grant", "Invalid code"));
    }
    Ok(())
}

fn client_auth(ctx: &HttpCtx, args: &Args, header: &str) -> (Option<String>, Option<String>, bool) {
    let id = string(args, "client_id");
    let secret = string(args, "client_secret");
    if present(args, "client_id") && present(args, "client_secret") {
        return (id.map(str::to_owned), secret.map(str::to_owned), false);
    }
    let Some(header) = request_header(ctx, header) else {
        return (id.map(str::to_owned), None, false);
    };
    let value = header
        .find("Basic")
        .into_iter()
        .chain(header.find("basic"))
        .min()
        .and_then(|offset| {
            auth::decode_base64(
                header[offset + 5..]
                    .trim_start_matches(char::is_whitespace)
                    .as_bytes(),
            )
        })
        .and_then(|bytes| String::from_utf8(bytes).ok());
    let mut parts = value
        .as_deref()
        .into_iter()
        .flat_map(|value| value.split(':'));
    (
        parts.next().map(str::to_owned),
        parts.next().map(str::to_owned),
        true,
    )
}

async fn authenticate_client(
    client: &ClientApp,
    secret: Option<String>,
    basic: bool,
) -> PdkResult<Option<OAuthError>> {
    if client.public {
        return Ok(secret
            .filter(|secret| !secret.trim_ascii().is_empty())
            .map(|_| {
                OAuthError::new(
                    "invalid_request",
                    "client_secret is disallowed for public clients",
                )
            }));
    }
    let authenticated = match (secret, client.secret.as_deref()) {
        (Some(input), Some(stored)) if client.hashed => {
            let stored = stored.to_owned();
            tokio::task::spawn_blocking(move || verify_secret(&input, &stored))
                .await
                .map_err(|_| PdkError::Internal("OAuth2 secret verification failed".into()))?
        }
        (Some(input), Some(stored)) => secure_eq(&input, stored),
        (None, None) => !client.hashed,
        _ => false,
    };
    Ok((!authenticated).then(|| OAuthError::invalid_client(basic)))
}

fn verify_secret(secret: &str, stored: &str) -> bool {
    use openssl::{hash::MessageDigest, pkcs5::pbkdf2_hmac};
    const PREFIX: &str = "$pbkdf2-sha512$i=10000,l=32$";
    let Some((encoded_salt, _)) = stored
        .strip_prefix(PREFIX)
        .and_then(|parts| parts.split_once('$'))
    else {
        return false;
    };
    let Some(salt) = auth::decode_base64(encoded_salt.as_bytes()) else {
        return false;
    };
    let mut derived = [0; 32];
    pbkdf2_hmac(
        secret.as_bytes(),
        &salt,
        10_000,
        MessageDigest::sha512(),
        &mut derived,
    )
    .is_ok()
        && secure_eq(
            stored,
            &format!(
                "{PREFIX}{}${}",
                STANDARD_NO_PAD.encode(salt),
                STANDARD_NO_PAD.encode(derived)
            ),
        )
}

// The code is opaque to clients. Retain the shared PostgreSQL schema by
// storing its redirect binding in the code itself. The complete value is
// looked up before checking the binding, so it cannot be altered at exchange.
fn bound_code(random: &str, redirect: &str) -> String {
    let digest = URL_SAFE_NO_PAD.encode(openssl::sha::sha256(redirect.as_bytes()));
    format!("r1.{random}.{digest}")
}

fn code_matches_redirect(code: &str, redirect: &str) -> bool {
    match code.strip_prefix("r1.") {
        Some(bound) => bound
            .split_once('.')
            .is_some_and(|(random, _)| secure_eq(code, &bound_code(random, redirect))),
        // Codes issued by Lua have no binding. The registered URI has
        // already been checked by select_redirect.
        None => true,
    }
}

fn select_redirect<'a>(args: &'a Args, uris: &'a [String]) -> Result<&'a str, OAuthError> {
    let uri = if present(args, "redirect_uri") {
        string(args, "redirect_uri")
    } else {
        uris.first().map(String::as_str)
    };
    uri.filter(|uri| uris.iter().any(|registered| registered == uri))
        .ok_or_else(|| OAuthError::new("invalid_request", INVALID_REDIRECT))
}

fn redirect_response(uri: &str, body: &Value, implicit: bool) -> String {
    use std::fmt::Write;

    let Ok((prefix, suffix)) = kyorux_config::oauth2_redirect_parts(uri) else {
        return uri.to_owned();
    };
    let (path, query) = suffix
        .split_once('?')
        .map_or((suffix, None), |(path, q)| (path, Some(q)));
    let (path, params) = path
        .split_once(';')
        .map_or((path, None), |(path, p)| (path, Some(p)));
    let mut redirect = prefix.to_owned();
    for segment in path.split('/').filter(|part| !part.is_empty()) {
        redirect.push('/');
        for byte in percent_encoding::percent_decode_str(segment) {
            if byte.is_ascii_alphanumeric() || b"-_.!~*'():@&=+$,".contains(&byte) {
                redirect.push(char::from(byte));
            } else {
                write!(redirect, "%{byte:02x}").expect("writing to a String");
            }
        }
    }
    if path.ends_with('/') {
        redirect.push('/');
    }
    if let Some(params) = params {
        redirect.push(';');
        redirect.push_str(params);
    }
    let response = body.as_object().expect("OAuth2 response object");
    if implicit {
        if let Some(query) = query {
            redirect.push('?');
            redirect.push_str(query);
        }
        redirect.push('#');
        redirect.push_str(&redirect_args(response));
    } else {
        let Value::Object(mut args) =
            kyorux_pdk::body::arguments(query.unwrap_or("").as_bytes(), 100)
        else {
            unreachable!("query arguments are an object");
        };
        args.extend(response.clone());
        redirect.push('?');
        redirect.push_str(&redirect_args(&args));
    }
    redirect
}

// LuaSocket url.escape leaves alphanumeric characters and underscores.
fn redirect_args(args: &Args) -> String {
    fn escape(text: &str) -> String {
        use std::fmt::Write;
        let mut escaped = String::new();
        for byte in text.bytes() {
            if byte.is_ascii_alphanumeric() || byte == b'_' {
                escaped.push(char::from(byte));
            } else {
                write!(escaped, "%{byte:02x}").expect("writing to a String");
            }
        }
        escaped
    }

    fn encode(encoded: &mut Vec<String>, name: &str, value: &Value) {
        match value {
            Value::Array(values) => {
                for (index, value) in values.iter().enumerate() {
                    encode(encoded, &format!("{name}[{}]", index + 1), value);
                }
            }
            Value::Object(fields) => {
                for (field, value) in fields {
                    encode(encoded, &format!("{name}.{field}"), value);
                }
            }
            Value::String(value) if value.is_empty() => encoded.push(name.to_owned()),
            Value::String(value) => encoded.push(format!("{}={}", escape(name), escape(value))),
            Value::Null => encoded.push(format!("{}=", escape(name))),
            value => encoded.push(format!("{}={}", escape(name), escape(&value.to_string()))),
        }
    }
    let mut encoded = Vec::new();
    for (name, value) in args {
        encode(&mut encoded, name, value);
    }
    encoded.join("&")
}

fn string<'a>(args: &'a Args, name: &str) -> Option<&'a str> {
    args.get(name)?.as_str()
}

fn present(args: &Args, name: &str) -> bool {
    args.get(name)
        .is_some_and(|value| value != &Value::Bool(false))
}

fn user_id(args: &Args) -> Option<&str> {
    string(args, "authenticated_userid").filter(|user| !user.trim_ascii().is_empty())
}

fn provision_error() -> OAuthError {
    OAuthError::new("invalid_provision_key", "Invalid provision_key")
}

fn random() -> PdkResult<String> {
    kyorux_config::random_string()
        .map_err(|_| PdkError::Internal("OAuth2 random generation failed".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use kyorux_pdk::{DefaultsProfile, LocalBody, MemoryStore, RequestInfo, SharedDicts};
    use std::sync::Arc;

    #[tokio::test]
    async fn public_clients_cannot_use_client_credentials() {
        let config = Config::parse(
            &json!({"enable_client_credentials": true}),
            DefaultsProfile::Kyorux,
        )
        .unwrap();
        let instance = Instance {
            config,
            id: Uuid::nil(),
            store: None,
        };
        let mut entities = MemoryStore::default();
        entities.insert(
            "oauth2_credentials",
            json!({"id": Uuid::nil(), "client_id": "public-app", "client_type": "public"}),
            &["client_id"],
        );
        let ctx = HttpCtx::new(
            RequestInfo {
                method: http::Method::POST,
                scheme: "https".into(),
                host: "gateway.test".into(),
                path: "/oauth2/token".into(),
                raw_query: Some("grant_type=client_credentials&client_id=public-app".into()),
                headers: http::HeaderMap::new(),
                client_ip: "127.0.0.1".parse().unwrap(),
            },
            Arc::new(entities),
            Arc::new(SharedDicts::new()),
        );
        let Flow::Exit(response) = instance.endpoint(&ctx, Endpoint::Token).await.unwrap() else {
            panic!("expected a local response");
        };
        assert_eq!(response.status, StatusCode::BAD_REQUEST);
        let LocalBody::Json(body) = response.body else {
            panic!("expected an OAuth2 error body");
        };
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["error"], "unauthorized_client");
    }

    #[tokio::test]
    async fn exchange_rejects_a_different_registered_redirect_before_issuance() {
        // Rust-only: a code is tied to the URI selected at authorization.
        let first = "https://client.test/first";
        let second = "https://client.test/second";
        let code = bound_code("random", second);
        let instance = Instance {
            config: Config::parse(
                &json!({"enable_authorization_code": true}),
                DefaultsProfile::Kyorux,
            )
            .unwrap(),
            id: Uuid::nil(),
            store: None,
        };
        let mut entities = MemoryStore::new();
        entities.insert(
            "oauth2_authorization_codes",
            json!({"id":Uuid::new_v4(), "code":code, "credential":{"id":Uuid::nil()}}),
            &["code"],
        );
        let ctx = HttpCtx::new(
            RequestInfo {
                method: http::Method::POST,
                scheme: "https".into(),
                host: "gateway.test".into(),
                path: "/oauth2/token".into(),
                raw_query: None,
                headers: http::HeaderMap::new(),
                client_ip: "127.0.0.1".parse().unwrap(),
            },
            Arc::new(entities),
            Arc::new(SharedDicts::new()),
        );
        let client = ClientApp {
            id: Uuid::nil(),
            secret: None,
            hashed: false,
            public: false,
            redirects: Some(vec![first.into(), second.into()]),
        };
        let args = json!({"code":code, "redirect_uri":first})
            .as_object()
            .unwrap()
            .clone();
        let result = instance.exchange_code(&ctx, &args, &client, None).await;
        let Err(ExchangeError::OAuth(error)) = result else {
            panic!("expected a redirect error");
        };
        assert_eq!(error.body()["error_description"], INVALID_REDIRECT);
    }

    #[test]
    fn authorization_code_binding_preserves_legacy_codes() {
        // Rust-only: the reference checks registration without binding the code.
        let first = "https://client.test/first";
        let second = "https://client.test/second";
        let code = bound_code("random", second);
        assert!(code_matches_redirect(&code, second));
        assert!(!code_matches_redirect(&code, first));
        assert!(code_matches_redirect("legacy", first));
        assert!(code_matches_redirect("legacy", second));
    }

    #[test]
    fn verifies_lua_pbkdf2_vector() {
        // spec/03-plugins/25-oauth2/05-kdf_spec.lua at 8721e38d9.
        let stored = "$pbkdf2-sha512$i=10000,l=32$YSBsaXR0ZSBiaXQsIGp1c3QgYSBsaXR0bGUgYml0$z6ysNworexAhDELywIDi0ba0B0T7F/MBZ6Ige9lWRYI";
        assert!(verify_secret("tofu", stored));
        assert!(!verify_secret("bun", stored));
        let derived = kyorux_config::hash_oauth2_secret("tofu").unwrap();
        assert_ne!(stored, derived);
        assert!(verify_secret("tofu", &derived));
        assert!(!verify_secret("tofu", "$pbkdf2-sha512$i=10000,l=32$bad"));
    }

    #[test]
    fn validates_pkce_and_matches_the_lua_redirect_error() {
        let config = Config::parse(
            &json!({"enable_authorization_code":true,"pkce":"strict"}),
            DefaultsProfile::Kong,
        )
        .unwrap_or_else(|errors| panic!("{errors:?}"));
        let client = ClientApp {
            id: Uuid::nil(),
            secret: None,
            hashed: false,
            public: false,
            redirects: None,
        };
        let empty = Args::new();
        assert_eq!(
            config
                .challenge(&empty, Some(&client))
                .err()
                .unwrap()
                .description,
            "code_challenge is required for confidential clients",
        );
        let args = json!({"code_challenge":"1234","code_challenge_method":"foo"});
        let error = config
            .challenge(args.as_object().unwrap(), Some(&client))
            .err()
            .unwrap();
        let mut body = error.body();
        body["state"] = json!("hello");
        assert_eq!(
            redirect_response("http://google.test/kong", &body, false),
            "http://google.test/kong?error=invalid_request&error_description=code_challenge_method%20is%20not%20supported%2c%20must%20be%20S256&state=hello",
        );
        let data = json!({"code_verifier":"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"});
        let args = data.as_object().unwrap();
        assert!(verify_pkce(args, Some("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")).is_ok());
        assert_eq!(
            verify_pkce(args, Some("wrong")).err().unwrap().code,
            "invalid_grant"
        );
        assert_eq!(
            verify_pkce(&empty, None).err().unwrap().description,
            "code_verifier is required for PKCE authorization requests",
        );
    }

    #[test]
    fn validates_lua_schema_vectors() {
        let parse = |config| Config::parse(&config, DefaultsProfile::Kyorux);
        let valid = parse(json!({"enable_authorization_code":true}))
            .ok()
            .unwrap();
        assert_eq!(valid.provision_key.len(), 32);
        assert_eq!(valid.header.as_deref(), Some("authorization"));
        assert_eq!(valid.refresh_ttl, 1_209_600.0);
        assert!(!valid.reuse_refresh);
        assert!(valid.hide);
        let errors = parse(json!({"enable_authorization_code":true, "mandatory_scope":true, "refresh_token_ttl":252979200})).err().unwrap();
        assert!(
            errors
                .iter()
                .any(|e| e.path == "config.scopes" && e.message == "required field missing")
        );
        assert!(errors.iter().any(|e| e.path == "config.refresh_token_ttl"
            && e.message == "value should be between 0 and 100000000"));
        assert_eq!(parse(json!({})).err().unwrap()[0].path, "config");
        assert_eq!(
            parse(json!({"enable_password_grant":true, "persistent_refresh_token":true}))
                .err()
                .unwrap()[0]
                .path,
            "config.persistent_refresh_token",
        );
    }
}
