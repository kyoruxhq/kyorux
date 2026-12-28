//! Kyorux OIDC resource server and browser sessions.
mod identity;
mod introspection;
mod login;
mod logout;
mod provider;
mod refresh;
mod schema;
mod storage;
mod token;
mod urls;

use async_trait::async_trait;
use http::{Method, StatusCode, header};
use kyorux_pdk::{
    ConfigError, Flow, HttpCtx, LocalResponse, PdkResult, PluginFactory, PluginInstance,
    PluginScope, PluginSupport, RevisionTasks,
};
use provider::Provider;
use schema::Config;
use serde_json::Value;
use std::sync::Arc;

/// kong.ctx.shared.kyorux_oidc. Claims may contain sensitive data.
#[derive(Clone)]
pub struct OidcIdentity {
    pub claims: Value,
    pub scopes: Vec<String>,
    pub method: &'static str,
}

#[derive(Clone)]
pub(crate) struct IdentityHeaders(pub Vec<http::HeaderName>);

pub struct OidcFactory(pub Arc<kyorux_pdk::SharedDict>);
impl OidcFactory {
    fn config(&self, raw: &Value, protocols: &[&str]) -> Result<Config, Vec<ConfigError>> {
        let mut c = Config::parse(raw, protocols)?;
        if let Some(browser) = &mut c.browser {
            browser.store.revocations = self.0.clone();
        }
        Ok(c)
    }
}
impl PluginFactory for OidcFactory {
    fn name(&self) -> &'static str {
        "kyorux-oidc"
    }
    fn priority(&self) -> i32 {
        1050
    }
    fn version(&self) -> &'static str {
        crate::KONG_VERSION
    }
    fn no_consumer(&self) -> bool {
        true
    }
    fn build(
        &self,
        raw: &Value,
        scope: PluginScope,
    ) -> Result<Arc<dyn PluginInstance>, Vec<ConfigError>> {
        let c = self.config(raw, &["http", "https"])?;
        Ok(Arc::new(Oidc(Provider::new(c, scope, "")?)))
    }
    fn build_for_revision(
        &self,
        raw: &Value,
        scope: PluginScope,
        plugin_id: &str,
        protocols: &[&str],
    ) -> Result<PluginSupport, Vec<ConfigError>> {
        let c = self.config(raw, protocols)?;
        Ok(PluginSupport::Native(Arc::new(Oidc(Provider::new(
            c, scope, plugin_id,
        )?))))
    }
}
struct Oidc(Arc<Provider>);

#[derive(Debug, PartialEq, Eq)]
enum Failure {
    Missing,
    Malformed,
    Invalid,
    Forbidden,
    Unavailable,
    Internal,
}
impl Failure {
    fn response(self, c: &Config) -> Flow {
        let mut challenge = format!("Bearer realm=\"{}\"", c.realm);
        let mut status = StatusCode::UNAUTHORIZED;
        match self {
            Self::Internal => {
                return Flow::Exit(LocalResponse::error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Some("An unexpected error occurred"),
                ));
            }
            Self::Missing => (),
            Self::Malformed => challenge.push_str(", error=\"invalid_request\""),
            Self::Invalid => challenge.push_str(", error=\"invalid_token\""),
            Self::Forbidden => {
                status = StatusCode::FORBIDDEN;
                challenge.push_str(&format!(
                    ", error=\"insufficient_scope\", scope=\"{}\"",
                    c.required_scopes.join(" ")
                ));
            }
            Self::Unavailable => {
                return Flow::Exit(LocalResponse::error(
                    c.unavailable,
                    Some("Service Unavailable"),
                ));
            }
        }
        Flow::Exit(
            LocalResponse::error(status, status.canonical_reason()).with_header(
                header::WWW_AUTHENTICATE,
                crate::escape_header_value(&challenge),
            ),
        )
    }
}

fn bearer(value: &[u8]) -> bool {
    value
        .split(u8::is_ascii_whitespace)
        .next()
        .is_some_and(|s| s.eq_ignore_ascii_case(b"bearer"))
}
fn credentials(value: &[u8], limit: usize) -> Result<&str, Failure> {
    if !bearer(value) {
        return Err(Failure::Missing);
    }
    let rest = &value[6..];
    if !rest.starts_with(b" ") {
        return Err(Failure::Malformed);
    }
    let raw = std::str::from_utf8(rest)
        .map_err(|_| Failure::Invalid)?
        .trim_matches(' ');
    if raw.is_empty() || raw.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(Failure::Malformed);
    }
    let core = raw.trim_end_matches('=');
    if raw.len() > limit
        || core.is_empty()
        || !core
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~+/".contains(&b))
    {
        return Err(Failure::Invalid);
    }
    Ok(raw)
}

impl Oidc {
    async fn authenticate(&self, ctx: &mut HttpCtx, auth: &[u8]) -> Result<(), Failure> {
        let c = &self.0.c;
        let raw = credentials(auth, c.max_token_size)?;
        let (result, method) = if c.bearer && !c.introspect_jwts && token::compact(raw) {
            (self.0.verify(raw).await, "bearer")
        } else if c.introspection {
            (self.0.introspect(raw).await, "introspection")
        } else {
            return Err(Failure::Invalid);
        };
        if matches!(result, Err(Failure::Unavailable)) {
            self.0.warn_unavailable(method);
        }
        identity::apply(c, ctx, result?, method)
    }
}

#[async_trait]
impl PluginInstance for Oidc {
    fn instrumented_phases(&self) -> kyorux_pdk::InstrumentedPhases {
        kyorux_pdk::InstrumentedPhases {
            access: true,
            header_filter: false,
        }
    }

    fn init(&self, tasks: &mut RevisionTasks) -> PdkResult<()> {
        self.0.start(tasks);
        Ok(())
    }
    async fn access(&self, ctx: &mut HttpCtx) -> PdkResult<Flow> {
        let c = &self.0.c;
        let headers = &ctx.upstream.headers;
        if headers.get_all(header::AUTHORIZATION).iter().count() > 1 {
            return Ok(Flow::Exit(LocalResponse::error(
                StatusCode::BAD_REQUEST,
                None,
            )));
        }
        let auth = headers.get(header::AUTHORIZATION).cloned();
        let value = auth.as_ref().map_or(&[][..], |v| v.as_bytes());
        let is_bearer = bearer(value);
        identity::clear(c, ctx);
        if let Some(browser) = &c.browser
            && let Some(result) = browser.reserved(&self.0, ctx).await
        {
            return Ok(result.unwrap_or_else(|e| e.response(c)));
        }
        if (!c.preflight && ctx.request.method == Method::OPTIONS)
            || (c.anonymous.is_some() && ctx.client.is_authenticated())
        {
            identity::skipped(ctx);
            identity::hide(c, ctx, is_bearer, false, auth);
            return Ok(Flow::Continue);
        }
        let result = match &c.browser {
            Some(browser) if !is_bearer => browser.authenticate(&self.0, ctx).await,
            _ => self.authenticate(ctx, value).await.map(|()| Flow::Continue),
        };
        match result {
            Ok(flow) => {
                identity::hide(c, ctx, is_bearer, is_bearer, auth);
                Ok(flow)
            }
            Err(Failure::Invalid | Failure::Missing | Failure::Malformed)
                if c.anonymous.is_some() =>
            {
                identity::hide(c, ctx, is_bearer, false, auth);
                ctx.shared.remove::<crate::acl::AuthenticatedGroups>();
                let flow = crate::auth::set_anonymous(ctx, c.anonymous.as_deref().unwrap());
                Ok(match flow {
                    Flow::Continue => flow,
                    Flow::Exit(_) => Flow::Exit(LocalResponse::error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Some("An unexpected error occurred"),
                    )),
                })
            }
            Err(failure) => Ok(failure.response(c)),
        }
    }
}

#[cfg(test)]
mod tests;
