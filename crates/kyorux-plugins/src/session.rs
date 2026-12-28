//! Cookie sessions are restored before other auth plugins and saved after them.
mod schema;

pub use schema::default_secret;

use async_trait::async_trait;
use http::{
    HeaderName, HeaderValue, Method, StatusCode,
    header::{COOKIE, SET_COOKIE},
};
use kyorux_pdk::{
    ConfigError, Credential, Flow, HttpCtx, LocalResponse, PdkResult, PluginFactory,
    PluginInstance, PluginScope, cookies,
};
use kyorux_session::{Codec, Properties, Session};
use serde_json::{Value, json};
use std::{
    sync::{Arc, Mutex, PoisonError},
    time::{SystemTime, UNIX_EPOCH},
};

use crate::{
    acl::AuthenticatedGroups,
    auth::{X_AUTHENTICATED_GROUPS, set_consumer, to_consumer},
    escape_header_value,
};

pub struct SessionFactory;

impl PluginFactory for SessionFactory {
    fn name(&self) -> &'static str {
        "session"
    }
    fn priority(&self) -> i32 {
        1900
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
        _: PluginScope,
    ) -> Result<Arc<dyn PluginInstance>, Vec<ConfigError>> {
        let settings = kyorux_pdk::BuildSettings::current();
        if let Some(reference) = config
            .get("secret")
            .and_then(Value::as_str)
            .and_then(|value| kyorux_pdk::vault::custom_reference(value, &settings))
        {
            return Ok(Arc::new(VaultSession::new(
                config,
                reference,
                settings.custom_vaults.unwrap(),
            )?));
        }
        Ok(Arc::new(SessionPlugin::parse(config)?))
    }
}

/// Keep the session's resolved secret consistent across access and header filter,
/// while allowing the vault rotation worker to refresh it for the next request.
struct VaultSession {
    config: Value,
    reference: String,
    vaults: Arc<dyn kyorux_pdk::vault::CustomVaults>,
    baseline: Arc<SessionPlugin>,
    current: Mutex<Option<(String, Arc<SessionPlugin>)>>,
}

#[derive(Clone)]
struct RequestSession(Option<Arc<SessionPlugin>>);

impl VaultSession {
    fn new(
        config: &Value,
        reference: &str,
        vaults: Arc<dyn kyorux_pdk::vault::CustomVaults>,
    ) -> Result<Self, Vec<ConfigError>> {
        let secret = match vaults.get(reference) {
            Ok(value) if !value.is_empty() => Some(value),
            Ok(_) | Err(kyorux_pdk::vault::VaultError::Unavailable(_)) => None,
            Err(error) => return Err(vec![ConfigError::new("config.secret", error.to_string())]),
        };
        let fallback = default_secret().map_err(|_| {
            vec![ConfigError::new(
                "config.secret",
                "unable to generate secret",
            )]
        })?;
        let baseline = Arc::new(SessionPlugin::parse_with_secret(config, Some(fallback))?);
        let current = Mutex::new(
            secret
                .map(|secret| {
                    SessionPlugin::parse_with_secret(config, Some(&secret))
                        .map(|plugin| (secret, Arc::new(plugin)))
                })
                .transpose()?,
        );
        Ok(Self {
            config: config.clone(),
            reference: reference.to_owned(),
            vaults,
            baseline,
            current,
        })
    }

    fn active(&self) -> Option<Arc<SessionPlugin>> {
        let secret = self
            .vaults
            .cached(&self.reference)
            .ok()
            .filter(|value| !value.is_empty())?;
        // A constructor panic leaves the previous complete cache entry in place.
        let mut current = self.current.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((cached, plugin)) = current.as_ref()
            && cached == &secret
        {
            return Some(plugin.clone());
        }
        let plugin = Arc::new(SessionPlugin::parse_with_secret(&self.config, Some(&secret)).ok()?);
        *current = Some((secret, plugin.clone()));
        Some(plugin)
    }
}

#[async_trait]
impl PluginInstance for VaultSession {
    fn instrumented_phases(&self) -> kyorux_pdk::InstrumentedPhases {
        self.baseline.instrumented_phases()
    }

    fn needs_request_body_for(&self, ctx: &HttpCtx) -> bool {
        self.baseline.needs_request_body_for(ctx)
    }

    async fn access(&self, ctx: &mut HttpCtx) -> PdkResult<Flow> {
        let active = self.active();
        ctx.shared.insert(RequestSession(active.clone()));
        if let Some(plugin) = active {
            plugin.access(ctx).await
        } else {
            tracing::warn!("session vault secret unavailable");
            Ok(Flow::Continue)
        }
    }

    fn header_filter(&self, ctx: &mut HttpCtx) -> PdkResult<()> {
        let active = ctx
            .shared
            .get::<RequestSession>()
            .map_or_else(|| self.active(), |request| request.0.clone());
        if let Some(plugin) = active {
            plugin.header_filter(ctx)?;
        }
        Ok(())
    }
}

struct SessionPlugin {
    name: String,
    audience: String,
    session: Codec,
    remember: Option<(String, Codec)>,
    request_headers: Vec<String>,
    response_headers: Vec<String>,
    logout_methods: Vec<String>,
    query: String,
    post: String,
    read_body: bool,
}

#[derive(Clone)]
struct Restored {
    consumer_id: String,
    credential_id: Option<String>,
}

pub(crate) fn clear_restored_identity(ctx: &mut HttpCtx) {
    if ctx.shared.remove::<Restored>().is_some() {
        let headers = [
            HeaderName::from_static("session-id"),
            HeaderName::from_static("session-subject"),
            HeaderName::from_static("session-audience"),
            HeaderName::from_static("session-idling-timeout"),
            HeaderName::from_static("session-rolling-timeout"),
            HeaderName::from_static("session-absolute-timeout"),
            HeaderName::from_static("session-timeout"),
        ];
        ctx.upstream.clear_header_variants(&headers, false);
        for name in headers {
            ctx.response.headers.remove(name);
        }
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn cookie_header(ctx: &HttpCtx) -> String {
    ctx.request
        .headers
        .get_all(COOKIE)
        .iter()
        .map(|h| String::from_utf8_lossy(h.as_bytes()))
        .collect::<Vec<_>>()
        .join("; ")
}

fn emit(ctx: &mut HttpCtx, cookies: Vec<String>) {
    for s in cookies {
        if let Ok(mut value) = HeaderValue::from_str(&s) {
            value.set_sensitive(true);
            // resty.session replaces only the first matching cookie name.
            let name = s.split_once('=').expect("session cookie").0;
            let headers = &mut ctx.response.headers;
            if let http::header::Entry::Occupied(mut entry) = headers.entry(SET_COOKIE)
                && let Some(old) = entry.iter_mut().find(|old| {
                    old.as_bytes().split(|b| *b == b'=').next() == Some(name.as_bytes())
                })
            {
                *old = value;
            } else {
                headers.append(SET_COOKIE, value);
            }
        }
    }
}

impl SessionPlugin {
    fn accepts_method(&self, ctx: &HttpCtx) -> bool {
        self.logout_methods
            .iter()
            .any(|m| ctx.request.method == m.as_str())
    }

    async fn logout_requested(&self, ctx: &HttpCtx) -> bool {
        if !self.accepts_method(ctx) {
            return false;
        }
        if ctx.request.get_query_arg(&self.query).is_some() {
            return true;
        }
        self.read_body
            && matches!(ctx.request.method, Method::POST | Method::DELETE)
            && ctx
                .get_body(None, None, None)
                .await
                .is_ok_and(|(body, _)| body.get(&self.post).is_some_and(|v| v != false))
    }

    fn set_headers(
        &self,
        ctx: &mut HttpCtx,
        properties: &Properties,
        subject: Option<&str>,
        restored: bool,
    ) {
        let p = properties;
        let property = |field: &str| -> Option<HeaderValue> {
            match field {
                "id" => Some(escape_header_value(&p.id)),
                "subject" => subject.map(escape_header_value),
                "audience" => Some(escape_header_value(&self.audience)),
                "idling-timeout" => p.idle.map(HeaderValue::from),
                "rolling-timeout" => p.rolling.map(HeaderValue::from),
                "absolute-timeout" => p.absolute.map(HeaderValue::from),
                "timeout" => [p.idle, p.rolling, p.absolute]
                    .into_iter()
                    .flatten()
                    .min()
                    .map(HeaderValue::from),
                _ => None,
            }
        };
        let name = |field: &str| {
            HeaderName::from_bytes(format!("session-{field}").as_bytes())
                .expect("validated session header")
        };
        if restored {
            for field in &self.request_headers {
                if let Some(value) = property(field) {
                    ctx.upstream.set_header(name(field), value);
                }
            }
        }
        for field in &self.response_headers {
            if let Some(value) = property(field) {
                ctx.response.set_header(name(field), value);
            }
        }
    }

    fn audience_index(&self, session: &Session<'_>) -> Option<usize> {
        session
            .data
            .as_array()?
            .iter()
            .position(|row| row[1] == self.audience)
    }

    fn remembered(&self, raw: &str, time: u64) -> Option<Session<'_>> {
        self.remember.as_ref()?.1.open_cookie(raw, time).ok()
    }

    fn persist(
        &self,
        ctx: &mut HttpCtx,
        raw: &str,
        time: u64,
        data: &Value,
    ) -> kyorux_session::Result<()> {
        if let Some((_, codec)) = &self.remember {
            let mut persistent = self
                .remembered(raw, time)
                .unwrap_or_else(|| codec.create(Value::Null));
            persistent.data = data.clone();
            emit(ctx, persistent.save_cookie(time)?);
        }
        Ok(())
    }

    fn logout(
        &self,
        ctx: &mut HttpCtx,
        raw: &str,
        time: u64,
        mut session: Session<'_>,
        index: usize,
    ) -> kyorux_session::Result<()> {
        let rows = session
            .data
            .as_array_mut()
            .ok_or(kyorux_session::Error::Invalid)?;
        rows.remove(index);
        if rows.is_empty() {
            emit(ctx, session.expire_cookies()?);
            if let Some(remembered) = self.remembered(raw, time) {
                emit(ctx, remembered.expire_cookies()?);
            }
        } else {
            emit(ctx, session.save_cookie(time)?);
            self.persist(ctx, raw, time, &session.data)?;
        }
        Ok(())
    }

    async fn restore(&self, ctx: &mut HttpCtx) -> kyorux_session::Result<Flow> {
        let raw = cookie_header(ctx);
        let time = now();
        let session = match self.session.open_cookie(&raw, time) {
            Ok(session) => session,
            Err(_) => {
                let Some(remembered) = self.remembered(&raw, time) else {
                    return Ok(Flow::Continue);
                };
                if self.audience_index(&remembered).is_none() {
                    return Ok(Flow::Continue);
                }
                emit(ctx, remembered.save_cookie(time)?);
                let mut fresh = self.session.create(remembered.data);
                emit(ctx, fresh.save_and_open(time)?);
                fresh
            }
        };
        let Some(index) = self.audience_index(&session) else {
            return Ok(Flow::Continue);
        };
        if self.logout_requested(ctx).await {
            if self.logout(ctx, &raw, time, session, index).is_err() {
                tracing::warn!("session logout failed");
            }
            return Ok(Flow::Exit(LocalResponse::new(StatusCode::OK)));
        }
        let row = &session.data[index];
        let data = &row[0];
        let consumer = data[0]
            .as_str()
            .and_then(|id| ctx.entities().select("consumers", id));
        let Some(consumer) = consumer else {
            self.logout(ctx, &raw, time, session, index)?;
            return Ok(Flow::Continue);
        };
        let consumer = to_consumer(&consumer);
        let credential_id = data[1].as_str();
        let groups = data
            .get(2)
            .filter(|v| !v.is_null())
            .map(|g| serde_json::from_value::<Vec<String>>(g.clone()))
            .transpose()
            .map_err(|_| kyorux_session::Error::Invalid)?;
        let properties = match session.refresh_cookie(time) {
            Ok((cookies, properties)) => {
                emit(ctx, cookies);
                properties
            }
            Err(_) => {
                tracing::warn!("session refresh failed");
                session.properties()?
            }
        };
        self.set_headers(ctx, &properties, row[2].as_str(), true);
        ctx.upstream
            .clear_header_variants(&[X_AUTHENTICATED_GROUPS], false);
        if let Some(groups) = groups {
            ctx.upstream.set_header(
                X_AUTHENTICATED_GROUPS,
                escape_header_value(&groups.join(", ")),
            );
            ctx.shared.insert(AuthenticatedGroups(groups));
        }
        ctx.shared.insert(Restored {
            consumer_id: consumer.id.clone(),
            credential_id: credential_id.map(str::to_owned),
        });
        let credential = credential_id.map(|id| {
            (
                Credential {
                    id: id.into(),
                    consumer_id: Some(consumer.id.clone()),
                },
                id,
            )
        });
        set_consumer(ctx, Some(consumer), credential);
        Ok(Flow::Continue)
    }

    fn save(&self, ctx: &mut HttpCtx) -> kyorux_session::Result<()> {
        let (Some(consumer), Some(credential)) = (ctx.client.consumer(), ctx.client.credential())
        else {
            return Ok(());
        };
        if ctx.shared.get::<Restored>().is_some_and(|s| {
            s.consumer_id == consumer.id && s.credential_id.as_ref() == Some(&credential.id)
        }) {
            return Ok(());
        }
        let subject = consumer
            .username
            .as_ref()
            .or(consumer.custom_id.as_ref())
            .unwrap_or(&consumer.id)
            .clone();
        let mut data = vec![json!(consumer.id), json!(credential.id)];
        if let Some(groups) = ctx.shared.get::<AuthenticatedGroups>() {
            data.push(json!(groups.0));
        }
        let row = json!([data, self.audience, subject]);
        let raw = cookie_header(ctx);
        let time = now();
        let mut session = self
            .session
            .open_cookie(&raw, time)
            .unwrap_or_else(|_| self.session.create(json!([])));
        if let Some(index) = self.audience_index(&session) {
            session.data[index] = row;
        } else {
            session
                .data
                .as_array_mut()
                .expect("plugin session array")
                .push(row);
        }
        emit(ctx, session.save_and_open(time)?);
        self.set_headers(ctx, &session.properties()?, Some(&subject), false);
        self.persist(ctx, &raw, time, &session.data)
    }
}

#[async_trait]
impl PluginInstance for SessionPlugin {
    fn instrumented_phases(&self) -> kyorux_pdk::InstrumentedPhases {
        kyorux_pdk::InstrumentedPhases {
            access: true,
            header_filter: true,
        }
    }

    fn needs_request_body_for(&self, ctx: &HttpCtx) -> bool {
        self.read_body
            && matches!(ctx.request.method, Method::POST | Method::DELETE)
            && self.accepts_method(ctx)
            && ctx.request.get_query_arg(&self.query).is_none()
            && (cookies::first(&ctx.request.headers, &self.name).is_some()
                || self
                    .remember
                    .as_ref()
                    .is_some_and(|(name, _)| cookies::first(&ctx.request.headers, name).is_some()))
    }

    async fn access(&self, ctx: &mut HttpCtx) -> PdkResult<Flow> {
        Ok(self.restore(ctx).await.unwrap_or_else(|_| {
            tracing::warn!("session restore failed");
            Flow::Continue
        }))
    }

    fn header_filter(&self, ctx: &mut HttpCtx) -> PdkResult<()> {
        if self.save(ctx).is_err() {
            tracing::warn!("session save failed");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
