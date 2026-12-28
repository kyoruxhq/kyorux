//! `basic-auth`, ported from kyorux-gateway `kong/plugins/basic-auth/`.

use std::str;
use std::sync::{Arc, LazyLock};

use async_trait::async_trait;
use http::{
    HeaderName, HeaderValue, StatusCode,
    header::{AUTHORIZATION, PROXY_AUTHORIZATION, WWW_AUTHENTICATE},
};
use kyorux_config::BasicAuthCredential;
use kyorux_pdk::schema::{ConfigReader, ERR_REQUIRED};
use kyorux_pdk::{
    ConfigError, Credential, DefaultsProfile, Flow, HttpCtx, LocalResponse, PdkError, PdkResult,
    PluginFactory, PluginInstance, PluginScope,
};
use regex::bytes::Regex;
use serde_json::Value;
use subtle::ConstantTimeEq;

use crate::auth::{set_anonymous, set_consumer, to_consumer};
use crate::escape_header_value;

static BASIC_HEADER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?-u:[\x09-\x0d ]*[Bb]asic[\x09-\x0d ]*(.+))").expect("valid Basic header pattern")
});
static BASIC_PARTS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?-u:([^:]+):(.*))").expect("valid Basic credentials pattern"));

pub struct BasicAuthFactory {
    defaults: DefaultsProfile,
}

impl BasicAuthFactory {
    pub fn new(defaults: DefaultsProfile) -> Self {
        Self { defaults }
    }
}

impl PluginFactory for BasicAuthFactory {
    fn name(&self) -> &'static str {
        "basic-auth"
    }

    fn priority(&self) -> i32 {
        1100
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
        let mut r = ConfigReader::new(config);
        for field in ["hide_credentials", "realm"] {
            if r.value(field).is_some_and(Value::is_null) {
                r.error(field, ERR_REQUIRED);
            }
        }
        let hide_credentials = r.bool("hide_credentials", Some(self.defaults.pick(true, false)));
        let realm = r.string("realm", "service");
        let anonymous = r.opt_string("anonymous");
        if realm.is_empty() {
            r.error("realm", "length must be at least 1");
        }
        if anonymous.as_deref() == Some("") {
            r.error("anonymous", "length must be at least 1");
        }
        r.finish()?;
        Ok(Arc::new(BasicAuth {
            hide_credentials: hide_credentials.unwrap_or_default(),
            anonymous,
            www_authenticate: escape_header_value(&format!("Basic realm=\"{realm}\"")),
        }))
    }
}

struct BasicAuth {
    hide_credentials: bool,
    anonymous: Option<String>,
    www_authenticate: HeaderValue,
}

impl BasicAuth {
    /// `None` lets the caller try the next header. A found username owns the
    /// authentication attempt even when its password is wrong.
    fn authenticate_header(&self, ctx: &mut HttpCtx, name: HeaderName) -> PdkResult<Option<bool>> {
        let decoded = ctx
            .upstream
            .headers
            .get(&name)
            .and_then(|header| BASIC_HEADER.captures(header.as_bytes()))
            .and_then(|captures| crate::auth::decode_base64(&captures[1]));
        let parts = match decoded.as_deref() {
            Some(decoded) => match BASIC_PARTS.captures(decoded) {
                Some(parts) => Some(parts),
                // Lua returns before hide_credentials when the decoded format is unrecognized.
                None => return Ok(None),
            },
            None => None,
        };
        if self.hide_credentials {
            ctx.upstream.clear_header(name.as_str());
        }
        let Some(parts) = parts else {
            return Ok(None);
        };
        let Ok(username) = str::from_utf8(&parts[1]) else {
            return Ok(None);
        };
        let Some(cred) = ctx
            .entities()
            .select_by("basicauth_credentials", "username", username)
        else {
            return Ok(None);
        };
        let consumer_id = cred["consumer"]["id"]
            .as_str()
            .ok_or_else(|| PdkError::Internal("basic-auth credential without consumer".into()))?;
        let password_hash = cred["password"].as_str().ok_or_else(|| {
            PdkError::Internal("basic-auth credential without password hash".into())
        })?;
        let supplied_hash = BasicAuthCredential::hash_password(consumer_id, &parts[2]);
        if !bool::from(password_hash.as_bytes().ct_eq(supplied_hash.as_bytes())) {
            return Ok(Some(false));
        }
        let consumer = ctx
            .entities()
            .select("consumers", consumer_id)
            .map(|c| to_consumer(&c));
        let credential = Credential {
            id: cred["id"].as_str().unwrap_or_default().into(),
            consumer_id: Some(consumer_id.into()),
        };
        set_consumer(ctx, consumer, Some((credential, username)));
        ctx.shared
            .insert(crate::auth::CredentialUsername(username.to_owned()));
        Ok(Some(true))
    }
}

#[async_trait]
impl PluginInstance for BasicAuth {
    fn instrumented_phases(&self) -> kyorux_pdk::InstrumentedPhases {
        kyorux_pdk::InstrumentedPhases {
            access: true,
            header_filter: false,
        }
    }

    async fn access(&self, ctx: &mut HttpCtx) -> PdkResult<Flow> {
        if self.anonymous.is_some() && ctx.client.is_authenticated() {
            return Ok(Flow::Continue);
        }
        for name in [PROXY_AUTHORIZATION, AUTHORIZATION] {
            match self.authenticate_header(ctx, name)? {
                Some(true) => return Ok(Flow::Continue),
                Some(false) => break,
                None => {}
            }
        }
        if let Some(anonymous) = &self.anonymous {
            return Ok(set_anonymous(ctx, anonymous));
        }
        Ok(Flow::Exit(
            LocalResponse::error(StatusCode::UNAUTHORIZED, Some("Unauthorized"))
                .with_header(WWW_AUTHENTICATE, self.www_authenticate.clone()),
        ))
    }
}

#[cfg(test)]
mod tests;
