//! Simple LDAP bind, with a connection pool and credential cache per plugin instance.
use std::{
    fmt::Write,
    num::NonZeroUsize,
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use http::{
    HeaderValue, StatusCode,
    header::{AUTHORIZATION, PROXY_AUTHORIZATION, WWW_AUTHENTICATE},
};
use kyorux_pdk::{
    ConfigError, Credential, DefaultsProfile, Flow, HttpCtx, LocalResponse, PdkError, PdkResult,
    PluginFactory, PluginInstance, PluginScope, RevisionTasks,
    schema::{ConfigReader, ERR_REQUIRED},
    state::Flights,
};
use ldap3::{Ldap, LdapConnAsync, LdapConnSettings, LdapError};
use lru::LruCache;
use openssl::sha::Sha256;
use regex::bytes::Regex;
use serde_json::Value;
use tokio::{
    sync::Semaphore,
    time::{Instant, timeout},
};

use crate::{
    auth::{decode_base64, set_anonymous, set_consumer},
    escape_header_value,
};

pub struct LdapAuthFactory(pub DefaultsProfile);

impl PluginFactory for LdapAuthFactory {
    fn name(&self) -> &'static str {
        "ldap-auth"
    }
    fn version(&self) -> &'static str {
        crate::KONG_VERSION
    }
    fn priority(&self) -> i32 {
        1200
    }
    fn no_consumer(&self) -> bool {
        true
    }

    fn build(
        &self,
        config: &Value,
        _: PluginScope,
    ) -> Result<Arc<dyn PluginInstance>, Vec<ConfigError>> {
        Ok(Arc::new(LdapAuth::parse(config, self.0)?))
    }
}

struct LdapAuth {
    url: String,
    settings: LdapConnSettings,
    attribute: String,
    base_dn: String,
    prefix: String,
    ttl: Duration,
    timeout: Duration,
    keepalive: Duration,
    hide: bool,
    anonymous: Option<String>,
    scheme: Regex,
    challenge: HeaderValue,
    cache: Mutex<LruCache<[u8; 32], (Instant, bool)>>,
    flights: Flights<[u8; 32]>,
    slots: Semaphore,
    idle: Arc<Mutex<Vec<(Instant, Ldap)>>>,
}

fn duration(
    reader: &mut ConfigReader<'_>,
    field: &'static str,
    default: f64,
    scale: f64,
) -> Duration {
    let n = reader.opt_number(field).unwrap_or(default);
    if !(0.0..=u32::MAX as f64).contains(&n) {
        reader.error(
            field,
            "expected a non-negative duration within 32-bit range",
        );
        return Duration::ZERO;
    }
    Duration::from_secs_f64(n / scale)
}

fn unavailable() -> PdkError {
    PdkError::Internal("ldap-auth: directory unavailable".into())
}

fn ldap_connector() -> Result<native_tls::TlsConnector, Box<dyn std::error::Error>> {
    let settings = kyorux_pdk::BuildSettings::current();
    let trust = kyorux_pdk::ClientTrust::resolve(settings.tls.as_deref())?;
    let mut builder = native_tls::TlsConnector::builder();
    builder.disable_built_in_roots(true);
    for root in &trust.roots {
        builder.add_root_certificate(native_tls::Certificate::from_der(&root.to_der()?)?);
    }
    Ok(builder.build()?)
}

impl LdapAuth {
    fn parse(config: &Value, defaults: DefaultsProfile) -> Result<Self, Vec<ConfigError>> {
        let mut r = ConfigReader::new(config);
        for field in [
            "ldap_port",
            "ldaps",
            "start_tls",
            "verify_ldap_host",
            "cache_ttl",
            "hide_credentials",
        ] {
            if r.value(field).is_some_and(Value::is_null) {
                r.error(field, ERR_REQUIRED);
            }
        }
        let mut required = |field| {
            if r.value(field).is_none_or(Value::is_null) {
                r.error(field, ERR_REQUIRED);
            }
            r.string(field, "")
        };
        let host = required("ldap_host");
        let base_dn = required("base_dn");
        let attribute = required("attribute");
        if !host.is_empty() && !kyorux_config::valid_plugin_host(&host) {
            r.error("ldap_host", "invalid host");
        }
        let port = r.opt_number("ldap_port").unwrap_or(389.);
        if port.fract() != 0. || !(1.0..=65535.).contains(&port) {
            r.error("ldap_port", "expected an integer between 1 and 65535");
        }
        let ldaps = r.bool("ldaps", None).unwrap_or(false);
        let start = r.bool("start_tls", None).unwrap_or(false);
        if ldaps && start {
            r.error(
                "@entity",
                "'ldaps' and 'start_tls' cannot be enabled simultaneously",
            );
        }
        let verify = r.bool("verify_ldap_host", None).unwrap_or(false);
        let ttl = duration(&mut r, "cache_ttl", 60., 1.);
        let timeout = duration(&mut r, "timeout", 10000., 1000.);
        let keepalive = duration(&mut r, "keepalive", 60000., 1000.);
        let hide = r
            .bool("hide_credentials", None)
            .unwrap_or(defaults.pick(true, false));
        let anonymous = r.opt_string("anonymous");
        let kind = r.string("header_type", "ldap");
        let realm = r.opt_string("realm");
        for field in [
            "ldap_host",
            "base_dn",
            "attribute",
            "header_type",
            "anonymous",
            "realm",
        ] {
            if r.value(field).and_then(Value::as_str) == Some("") {
                r.error(field, "length must be at least 1");
            }
        }
        let scheme = Regex::new(&format!(r"(?-u)^\s*{}\s+", kind.to_ascii_lowercase()));
        if scheme.is_err() {
            r.error("header_type", "invalid regular expression");
        }
        r.finish()?;
        let mut challenge = if kind == "ldap" {
            "LDAP".to_owned()
        } else {
            kind
        };
        if let Some(realm) = realm {
            write!(challenge, " realm=\"{realm}\"").unwrap();
        }
        let protocol = if ldaps { "ldaps" } else { "ldap" };
        let prefix = format!(
            "{}:{port}:{base_dn}:{attribute}:{}:",
            host.to_ascii_lowercase(),
            ttl.as_secs()
        );
        let host = if host.parse::<std::net::Ipv6Addr>().is_ok() {
            format!("[{host}]")
        } else {
            host
        };
        let mut settings = LdapConnSettings::new()
            .set_starttls(start)
            .set_no_tls_verify(!verify);
        if verify && (ldaps || start) {
            let connector = ldap_connector()
                .map_err(|e| vec![ConfigError::new("config.verify_ldap_host", e.to_string())])?;
            settings = settings.set_connector(connector);
        }
        Ok(Self {
            url: format!("{protocol}://{host}:{port}"),
            settings,
            attribute,
            base_dn,
            prefix,
            ttl,
            timeout,
            keepalive,
            hide,
            anonymous,
            scheme: scheme.unwrap(),
            challenge: escape_header_value(&challenge),
            cache: Mutex::new(LruCache::new(NonZeroUsize::new(4096).unwrap())),
            flights: Flights::new(4096),
            slots: Semaphore::new(32),
            idle: Arc::default(),
        })
    }

    fn credentials(&self, header: &HeaderValue) -> Option<String> {
        let raw = header.as_bytes();
        let matched = self
            .scheme
            .find(&raw.to_ascii_lowercase())
            .map(|m| m.range())?;
        if matched.start != 0 {
            return None;
        }
        let start = matched.end;
        let mut pair = String::from_utf8(decode_base64(&raw[start..])?).ok()?;
        // PCRE $ accepts a final newline, but dot does not match it.
        if pair.ends_with('\n') {
            pair.pop();
        }
        let (_, password) = pair.split_once(':')?;
        if password.is_empty() || pair.contains('\n') {
            return None;
        }
        Some(pair)
    }

    fn cached(&self, key: &[u8; 32]) -> Option<bool> {
        let mut cache = self.cache.lock().unwrap();
        let (since, valid) = *cache.get(key)?;
        (self.ttl.is_zero() || since.elapsed() < self.ttl).then_some(valid)
    }

    fn cache_key(&self, username: &str, password: &str) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(self.prefix.as_bytes());
        hash.update(username.as_bytes());
        hash.update(b":");
        hash.update(password.as_bytes());
        hash.finish()
    }

    async fn authenticate(&self, username: &str, password: &str) -> PdkResult<Option<Credential>> {
        let key = self.cache_key(username, password);
        let valid = if let Some(valid) = self.cached(&key) {
            valid
        } else {
            timeout(self.timeout, async {
                // Like kong.cache:get, coalesce concurrent misses for one credential.
                let _guard = self.flights.enter(key).await.ok_or_else(unavailable)?;
                if let Some(valid) = self.cached(&key) {
                    return Ok(valid);
                }
                let dn = format!(
                    "{}={},{}",
                    self.attribute,
                    escape_dn_value(username),
                    self.base_dn
                );
                let valid = self.bind(&dn, password).await?;
                self.cache.lock().unwrap().put(key, (Instant::now(), valid));
                Ok::<_, PdkError>(valid)
            })
            .await
            .map_err(|_| unavailable())??
        };
        Ok(valid.then(|| {
            let mut id = String::from("ldap_auth_cache:");
            for b in key {
                write!(id, "{b:02x}").unwrap();
            }
            Credential {
                id,
                consumer_id: None,
            }
        }))
    }

    async fn bind(&self, dn: &str, password: &str) -> PdkResult<bool> {
        // A bind changes the identity of the entire socket. Never multiplex binds.
        let _slot = self.slots.acquire().await.map_err(|_| unavailable())?;
        let cached = {
            let mut idle = self.idle.lock().unwrap();
            idle.retain_mut(|(since, ldap)| {
                (self.keepalive.is_zero() || since.elapsed() < self.keepalive) && !ldap.is_closed()
            });
            idle.pop()
        };
        let mut ldap = if let Some((_, ldap)) = cached {
            ldap
        } else {
            match LdapConnAsync::with_settings(self.settings.clone(), &self.url).await {
                Ok((conn, ldap)) => {
                    tokio::spawn(conn.drive());
                    ldap
                }
                Err(LdapError::NativeTLS { .. }) => return Ok(false),
                Err(_) => return Err(unavailable()),
            }
        };
        let result = ldap
            .simple_bind(dn, password)
            .await
            .map_err(|_| unavailable())?;
        self.idle.lock().unwrap().push((Instant::now(), ldap));
        Ok(result.rc == 0)
    }
}

#[async_trait]
impl PluginInstance for LdapAuth {
    fn instrumented_phases(&self) -> kyorux_pdk::InstrumentedPhases {
        kyorux_pdk::InstrumentedPhases {
            access: true,
            header_filter: false,
        }
    }

    fn init(&self, tasks: &mut RevisionTasks) -> PdkResult<()> {
        let keepalive = self.keepalive;
        if keepalive.is_zero() {
            return Ok(());
        }
        let pool = self.idle.clone();
        // Close idle sockets even if no subsequent bind checks them out.
        tasks.interval(keepalive.max(Duration::from_secs(1)), move || {
            pool.lock()
                .unwrap()
                .retain_mut(|(since, ldap)| since.elapsed() < keepalive && !ldap.is_closed());
            async {}
        })
    }

    async fn access(&self, ctx: &mut HttpCtx) -> PdkResult<Flow> {
        if self.anonymous.is_some() && ctx.client.is_authenticated() {
            return Ok(Flow::Continue);
        }
        for name in [PROXY_AUTHORIZATION, AUTHORIZATION] {
            if let Some(pair) = ctx
                .upstream
                .headers
                .get(name)
                .and_then(|v| self.credentials(v))
                && let Some((username, password)) = pair.split_once(':')
                && let Some(credential) = self.authenticate(username, password).await?
            {
                if self.hide {
                    ctx.upstream.clear_header(AUTHORIZATION.as_str());
                    ctx.upstream.clear_header(PROXY_AUTHORIZATION.as_str());
                }
                set_consumer(ctx, None, Some((credential, username)));
                ctx.shared
                    .insert(crate::auth::CredentialUsername(username.to_owned()));
                return Ok(Flow::Continue);
            }
        }
        if let Some(anonymous) = &self.anonymous {
            return Ok(set_anonymous(ctx, anonymous));
        }
        Ok(Flow::Exit(
            LocalResponse::error(StatusCode::UNAUTHORIZED, Some("Unauthorized"))
                .with_header(WWW_AUTHENTICATE, self.challenge.clone()),
        ))
    }
}

// RFC 4514 escaping for an attribute value in an RDN.
fn escape_dn_value(value: &str) -> String {
    let mut escaped = String::new();
    for (index, ch) in value.char_indices() {
        match ch {
            '\0' => escaped.push_str(r"\00"),
            ',' | '+' | '"' | '\\' | '<' | '>' | ';' | '=' => {
                escaped.push('\\');
                escaped.push(ch);
            }
            ' ' if index == 0 || index + 1 == value.len() => escaped.push_str(r"\ "),
            '#' if index == 0 => escaped.push_str(r"\#"),
            _ => escaped.push(ch),
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn config() -> Value {
        json!({"ldap_host":"EXAMPLE.com","base_dn":"dc=test","attribute":"cn"})
    }

    #[test]
    fn username_is_a_single_dn_attribute_value() {
        // Rust-only: the reference interpolates the username without RFC 4514 escaping.
        for (input, expected) in [
            ("ana", "ana"),
            ("ana,ou=external", r"ana\,ou\=external"),
            ("#first", r"\#first"),
            (" a ", r"\ a\ "),
            ("a\0b", r"a\00b"),
            (r#"a+"\<>;"#, r#"a\+\"\\\<\>\;"#),
            ("café", "café"),
        ] {
            assert_eq!(escape_dn_value(input), expected);
        }
    }

    #[test]
    fn schema_and_defaults() {
        let mut cfg = config();
        let plugin = LdapAuth::parse(&cfg, DefaultsProfile::Kyorux).unwrap();
        assert_eq!(plugin.url, "ldap://EXAMPLE.com:389");
        assert!(plugin.hide);
        assert_eq!(plugin.ttl, Duration::from_secs(60));
        assert_eq!(plugin.timeout, Duration::from_secs(10));
        assert_eq!(plugin.keepalive, Duration::from_secs(60));
        assert_eq!(plugin.challenge, "LDAP");
        cfg["ldap_port"] = 636.into();
        cfg["ldaps"] = true.into();
        let kong = LdapAuth::parse(&cfg, DefaultsProfile::Kong).unwrap();
        assert!(!kong.hide);
        assert_eq!(kong.url, "ldaps://EXAMPLE.com:636");
        cfg["start_tls"] = true.into();
        cfg["bind_dn"] = "admin".into();
        let errors = LdapAuth::parse(&cfg, DefaultsProfile::Kong).err().unwrap();
        assert_eq!(
            errors[0].message,
            "'ldaps' and 'start_tls' cannot be enabled simultaneously"
        );
        assert_eq!(errors[1].path, "config.bind_dn");
        let errors = LdapAuth::parse(&Value::Null, DefaultsProfile::Kong)
            .err()
            .unwrap();
        assert_eq!(errors.len(), 3);
        assert!(errors.iter().all(|e| e.message == ERR_REQUIRED));
    }

    #[test]
    fn parse_scheme_and_first_colon_as_lua() {
        let plugin = LdapAuth::parse(&config(), DefaultsProfile::Kyorux).unwrap();
        let parse = |header: &str| plugin.credentials(&HeaderValue::from_str(header).unwrap());
        for malformed in [
            "Basic dTpw",
            "LDAP",
            "LDAPdTpw",
            "LDAP /",
            "LDAP dQ==",
            "LDAP dTo=",
            "LDAP dTpwCnE=",
        ] {
            assert_eq!(parse(malformed), None);
        }
        assert_eq!(parse("  lDaP\t dTpwOnE=ignored").as_deref(), Some("u:p:q"));
        assert_eq!(parse("LDAP OnA").as_deref(), Some(":p"));
        assert_eq!(parse("ldap dTpwCg==").as_deref(), Some("u:p"));
    }

    #[tokio::test(start_paused = true)]
    async fn cache_separates_passwords_expires_both_results_and_preserves_lua_id() {
        let plugin = LdapAuth::parse(&config(), DefaultsProfile::Kyorux).unwrap();
        let yes = openssl::sha::sha256(b"example.com:389:dc=test:cn:60:u:p");
        let no = plugin.cache_key("u", "wrong");
        assert_eq!(yes, plugin.cache_key("u", "p"));
        for (key, valid) in [(yes, true), (no, false)] {
            plugin
                .cache
                .lock()
                .unwrap()
                .put(key, (Instant::now(), valid));
        }
        tokio::time::advance(Duration::from_secs(59)).await;
        assert!(plugin.authenticate("u", "wrong").await.unwrap().is_none());
        let cred = plugin.authenticate("u", "p").await.unwrap().unwrap();
        assert_eq!(
            cred.id,
            format!(
                "ldap_auth_cache:{}",
                yes.iter().map(|b| format!("{b:02x}")).collect::<String>()
            )
        );
        assert!(cred.consumer_id.is_none());
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(plugin.cached(&yes), None);
        assert_eq!(plugin.cached(&no), None);
    }

    #[tokio::test(start_paused = true)]
    async fn zero_ttl_is_still_bounded() {
        let mut cfg = config();
        cfg["cache_ttl"] = 0.into();
        let plugin = LdapAuth::parse(&cfg, DefaultsProfile::Kyorux).unwrap();
        let first = plugin.cache_key("u", "p");
        plugin
            .cache
            .lock()
            .unwrap()
            .put(first, (Instant::now(), true));
        tokio::time::advance(Duration::from_secs(86_400)).await;
        assert_eq!(plugin.cached(&first), Some(true));
        let mut cache = plugin.cache.lock().unwrap();
        let capacity = cache.cap().get();
        for n in 1..capacity {
            cache.put(
                plugin.cache_key(&n.to_string(), "p"),
                (Instant::now(), false),
            );
        }
        cache.put(plugin.cache_key("other", "p"), (Instant::now(), true));
        assert_eq!(cache.len(), capacity);
        assert!(!cache.contains(&first));
    }
}
