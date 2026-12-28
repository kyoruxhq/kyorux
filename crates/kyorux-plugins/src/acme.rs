//! Kong's global DB-less ACME plugin.
mod client;
mod crypto;
mod schema;
mod storage;

use std::{
    collections::HashSet,
    num::NonZeroUsize,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use async_trait::async_trait;
use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use http::{HeaderValue, StatusCode, header};
use kyorux_config::{CertificatePair, Config, valid_plugin_host};
use kyorux_pdk::client::{ClientConfig, HttpClient};
use kyorux_pdk::{
    BuildSettings, ConfigError, Flow, HttpCtx, InstrumentedPhases, LocalResponse, PdkError,
    PdkResult, PluginFactory, PluginInstance, PluginScope, RevisionTasks, SharedDict, SharedDicts,
};
use lru::LruCache;
use openssl::{asn1::Asn1Time, x509::X509};
use serde_json::{Value, json};
use tokio::{sync::mpsc, task::JoinSet};

use self::schema::Settings;
use self::storage::Storage;

pub const NAME: &str = "acme";
const PREFIX: &str = "/.well-known/acme-challenge/";
const CERT: &str = "kong_acme:cert_key:";
const RENEW: &str = "kong_acme:renew_config:";
const LAST_RUN: &str = "kong_acme:renew_last_run";
const DAY: Duration = Duration::from_secs(86_400);
const ORDER_TIMEOUT: Duration = Duration::from_secs(150);
const LOCK_TTL: Duration = Duration::from_secs(180);
const CONCURRENT_ORDERS: usize = 8;
const QUEUE_SIZE: usize = 64;
#[derive(Debug)]
enum Error {
    Ca(&'static str),
    CaStatus(StatusCode),
    Storage,
    Key,
    Certificate,
    Backoff,
    OrderLimit,
    Timeout,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ca(stage) => write!(f, "ACME CA: {stage}"),
            Self::CaStatus(status) => write!(f, "ACME CA returned HTTP {}", status.as_u16()),
            Self::Storage => f.write_str("ACME storage operation failed"),
            Self::Key => f.write_str("invalid or unavailable ACME private key"),
            Self::Certificate => f.write_str("invalid or unavailable ACME certificate"),
            Self::Backoff => f.write_str("ACME issuance is in failure backoff"),
            Self::OrderLimit => f.write_str("ACME dynamic issuance limit reached"),
            Self::Timeout => f.write_str("ACME issuance timed out"),
        }
    }
}

impl From<openssl::error::ErrorStack> for Error {
    fn from(_: openssl::error::ErrorStack) -> Self {
        Self::Key
    }
}

type Result<T> = std::result::Result<T, Error>;

#[derive(Default)]
pub struct AcmeFactory;

impl AcmeFactory {
    pub fn build_instance(
        value: &Value,
        scope: PluginScope,
        dicts: &SharedDicts,
        config: Option<&Config>,
    ) -> std::result::Result<Arc<Acme>, Vec<ConfigError>> {
        let mut errors: Vec<_> = [
            ("route", scope.route_id),
            ("service", scope.service_id),
            ("consumer", scope.consumer_id),
        ]
        .into_iter()
        .filter(|(_, scope)| scope.is_some())
        .map(|(field, _)| ConfigError::new(field, "value must be null"))
        .collect();
        let (settings, backend) = match schema::parse(value) {
            Ok(settings) if errors.is_empty() => settings,
            Ok(_) => return Err(errors),
            Err(schema) => {
                errors.extend(schema);
                return Err(errors);
            }
        };
        let configured_key = settings.account_key.as_ref().and_then(|reference| {
            let key = config?.acme_account_key(&reference.kid, reference.set.as_deref())?;
            kyorux_pdk::schema::ConfigReader::new(&Value::Null)
                .resolve_reference("account_key", key.to_owned())
        });
        let invalid = |field, error: Error| vec![ConfigError::new(field, error.to_string())];
        let storage = storage::open(backend, dicts).map_err(|e| invalid("config.storage", e))?;
        let http = HttpClient::new(ClientConfig::default())
            .map_err(|_| invalid("config.api_uri", Error::Ca("cannot initialize HTTP client")))?;
        let (send, receive) = mpsc::channel(QUEUE_SIZE);
        Ok(Arc::new(Acme {
            inner: Arc::new(Inner {
                settings,
                configured_key,
                error_default_type: BuildSettings::current().error_default_type,
                storage,
                http,
                account_lock: tokio::sync::Mutex::new(()),
                cache: Mutex::new(LruCache::new(NonZeroUsize::new(1024).unwrap())),
                pending: Mutex::new(HashSet::new()),
                order_counter: dicts.get("kyorux_acme_orders"),
                route_hosts: config.map(|config| {
                    config
                        .routes()
                        .iter()
                        .filter(|route| {
                            route.protocols.iter().any(|protocol| !protocol.is_stream())
                        })
                        .map(|route| route.hosts.clone().unwrap_or_default())
                        .collect()
                }),
            }),
            send,
            receive: Mutex::new(Some(receive)),
        }))
    }
}

impl PluginFactory for AcmeFactory {
    fn name(&self) -> &'static str {
        NAME
    }
    fn priority(&self) -> i32 {
        1705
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
        scope: PluginScope,
    ) -> std::result::Result<Arc<dyn PluginInstance>, Vec<ConfigError>> {
        AcmeFactory::build_instance(config, scope, &SharedDicts::new(), None)
            .map(|acme| acme as Arc<dyn PluginInstance>)
    }
}

pub struct Acme {
    inner: Arc<Inner>,
    send: mpsc::Sender<Job>,
    receive: Mutex<Option<mpsc::Receiver<Job>>>,
}

enum Job {
    Issue(Pending),
    Renew,
}

struct Pending {
    inner: Arc<Inner>,
    host: String,
}

impl Drop for Pending {
    fn drop(&mut self) {
        self.inner.pending.lock().unwrap().remove(&self.host);
    }
}

struct Inner {
    settings: Settings,
    configured_key: Option<String>,
    error_default_type: String,
    storage: Box<dyn Storage>,
    http: HttpClient,
    account_lock: tokio::sync::Mutex<()>,
    cache: Mutex<LruCache<String, CachedCertificate>>,
    pending: Mutex<HashSet<String>>,
    order_counter: Arc<SharedDict>,
    route_hosts: Option<Vec<Vec<String>>>,
}

struct CachedCertificate {
    fetched: Instant,
    pair: Option<Arc<CertificatePair>>,
}

impl Acme {
    pub async fn certificate(&self, host: &str) -> Option<Arc<CertificatePair>> {
        let host = host.to_ascii_lowercase();
        if !matches_domain(&self.inner.settings, &host) || !valid_order_host(&host) {
            return None;
        }
        let pair = match self.inner.cached_certificate(&host).await {
            Ok(pair) => pair,
            Err(error) => {
                tracing::warn!(%error, "ACME certificate lookup failed");
                return None;
            }
        };
        if pair.is_none() && self.inner.can_schedule(&host) {
            let mut pending = self.inner.pending.lock().unwrap();
            if pending.insert(host.clone()) {
                drop(pending);
                let _ = self.send.try_send(Job::Issue(Pending {
                    inner: self.inner.clone(),
                    host,
                }));
            }
        }
        pair
    }

    pub fn queue_renewal(&self) -> bool {
        self.send.try_send(Job::Renew).is_ok()
    }
}

#[async_trait]
impl PluginInstance for Acme {
    fn init(&self, tasks: &mut RevisionTasks) -> PdkResult<()> {
        let receive = self
            .receive
            .lock()
            .unwrap()
            .take()
            .ok_or_else(|| PdkError::Internal("ACME workers already initialized".into()))?;
        tasks.spawn(run_jobs(self.inner.clone(), receive));
        let send = self.send.clone();
        tasks.interval(DAY, move || {
            let send = send.clone();
            async move {
                let _ = send.send(Job::Renew).await;
            }
        })
    }

    fn instrumented_phases(&self) -> InstrumentedPhases {
        InstrumentedPhases {
            access: true,
            header_filter: false,
        }
    }

    async fn access(&self, ctx: &mut HttpCtx) -> PdkResult<Flow> {
        let req = &ctx.request;
        let host = req.host.trim_end_matches('.');
        if req.scheme != "http" || !matches_domain(&self.inner.settings, host) {
            return Ok(Flow::Continue);
        }
        let Some(path) = kyorux_router::normalize_path(&req.path) else {
            return Ok(Flow::Continue);
        };
        let Some(token) = path.strip_prefix(PREFIX).filter(|token| !token.is_empty()) else {
            return Ok(Flow::Continue);
        };
        if token == "x" {
            return Ok(Flow::Exit(
                LocalResponse::new(StatusCode::NOT_FOUND).with_body("Not found\n"),
            ));
        }
        if let Err(error) = self.inner.account().await {
            tracing::warn!(%error, "ACME challenge storage could not be initialized");
            return Ok(Flow::Continue);
        }
        // lua-resty-acme extracts the stored token from the unnormalized request URI.
        let raw = req
            .raw_query
            .as_ref()
            .map_or_else(|| req.path.clone(), |query| format!("{}?{query}", req.path));
        let error_response = |status| {
            let accept = req
                .get_header("accept")
                .or_else(|| req.get_header("content-type"))
                .unwrap_or(&self.inner.error_default_type);
            let content_type = kyorux_pdk::errors::response_type([accept]);
            LocalResponse::error(status, None)
                .with_header(header::CONTENT_TYPE, HeaderValue::from_static(content_type))
        };
        let Some((_, raw_token)) = raw.split_once(".well-known/acme-challenge/") else {
            return Ok(Flow::Exit(error_response(StatusCode::BAD_REQUEST)));
        };
        let response = match self.inner.storage.get(&challenge_key(raw_token)).await {
            Ok(Some(value)) => {
                let mut body = Vec::from(value.as_ref());
                body.push(b'\n');
                LocalResponse::new(StatusCode::OK).with_body(body)
            }
            Ok(None) => error_response(StatusCode::NOT_FOUND),
            Err(error) => {
                tracing::warn!(%error, "ACME challenge lookup failed");
                error_response(StatusCode::INTERNAL_SERVER_ERROR)
            }
        };
        Ok(Flow::Exit(response))
    }
}

async fn run_jobs(inner: Arc<Inner>, mut receive: mpsc::Receiver<Job>) {
    let mut jobs = JoinSet::new();
    let mut renewal = None;
    loop {
        tokio::select! {
            job = receive.recv(), if jobs.len() < CONCURRENT_ORDERS => match job {
                Some(Job::Issue(pending)) => {
                    let inner = inner.clone();
                    jobs.spawn(async move {
                        let result = inner.update(&pending.host, None, false).await;
                        if let Err(error) = result && !matches!(error, Error::Backoff | Error::OrderLimit) {
                            tracing::warn!(%error, "ACME issuance failed");
                        }
                        drop(pending);
                    });
                }
                Some(Job::Renew) if renewal.is_none() => {
                    let inner = inner.clone();
                    renewal = Some(jobs.spawn(async move {
                        if let Err(error) = inner.renew().await {
                            tracing::warn!(%error, "ACME renewal failed");
                        }
                    }).id());
                }
                Some(Job::Renew) => {}
                None => break,
            },
            result = jobs.join_next_with_id(), if !jobs.is_empty() => {
                match result {
                    Some(Ok((id, ()))) if renewal == Some(id) => renewal = None,
                    Some(Err(error)) => {
                        if renewal == Some(error.id()) {
                            renewal = None;
                        }
                        tracing::warn!("ACME background job failed");
                    }
                    _ => {}
                }
            }
        }
    }
}

impl Inner {
    fn dynamic_domain(&self, host: &str) -> bool {
        !self.settings.domains.iter().any(|domain| domain == host)
            && !self.route_hosts.as_ref().is_some_and(|routes| {
                routes
                    .iter()
                    .flatten()
                    .any(|pattern| !pattern.contains('*') && route_host_matches(pattern, host))
            })
    }

    fn can_schedule(&self, host: &str) -> bool {
        if !self.dynamic_domain(host) {
            return true;
        }
        if self.settings.require_dynamic_route
            && self.route_hosts.as_ref().is_some_and(|routes| {
                !routes.iter().any(|hosts| {
                    hosts.is_empty()
                        || hosts
                            .iter()
                            .any(|pattern| route_host_matches(pattern, host))
                })
            })
        {
            return false;
        }
        let limit = self.settings.max_dynamic_orders_per_hour;
        limit == 0 || self.order_counter.get("orders").unwrap_or_default() < limit
    }

    fn reserve_dynamic_order(&self, host: &str) -> bool {
        let limit = self.settings.max_dynamic_orders_per_hour;
        !self.dynamic_domain(host)
            || limit == 0
            || self
                .order_counter
                .incr("orders", 1, 0, Some(Duration::from_secs(3600)))
                <= limit
    }

    async fn account(&self) -> Result<String> {
        let key = format!(
            "kong_acme:account:{}:{}",
            self.settings.api,
            STANDARD.encode(&self.settings.email)
        );
        if let Some(record) = self.storage.get(&key).await? {
            return account_key(&record);
        }
        let _lock = self.account_lock.lock().await;
        if let Some(record) = self.storage.get(&key).await? {
            return account_key(&record);
        }
        let pem = if self.settings.account_key.is_some() {
            self.configured_key.clone().ok_or(Error::Key)?
        } else {
            tokio::task::spawn_blocking(|| crypto::pem(&crypto::generate(Some(4096))?))
                .await
                .map_err(|_| Error::Key)??
        };
        let record = Bytes::from(json!({"key": pem}).to_string());
        if self.storage.add(&key, record, None).await? {
            Ok(pem)
        } else {
            account_key(&self.storage.get(&key).await?.ok_or(Error::Storage)?)
        }
    }

    async fn cached_certificate(&self, host: &str) -> Result<Option<Arc<CertificatePair>>> {
        let cached = self
            .cache
            .lock()
            .unwrap()
            .get(host)
            .filter(|entry| {
                let ttl = if entry.pair.is_some() { 3600 } else { 5 };
                entry.fetched.elapsed() < Duration::from_secs(ttl)
            })
            .map(|entry| entry.pair.clone());
        if let Some(pair) = cached {
            return Ok(pair);
        }
        let start = Instant::now();
        let pair = self
            .load_certificate(host)
            .await?
            .map(|record| record.pair())
            .transpose()?
            .map(Arc::new);
        let mut cache = self.cache.lock().unwrap();
        if let Some(newer) = cache.peek(host).filter(|entry| entry.fetched > start) {
            return Ok(newer.pair.clone());
        }
        cache.put(
            host.into(),
            CachedCertificate {
                fetched: start,
                pair: pair.clone(),
            },
        );
        Ok(pair)
    }

    async fn load_certificate(&self, host: &str) -> Result<Option<CertRecord>> {
        self.storage
            .get(&format!("{CERT}{host}"))
            .await?
            .map(|bytes| CertRecord::parse(&bytes))
            .transpose()
    }

    async fn update(&self, host: &str, previous: Option<CertRecord>, force: bool) -> Result<()> {
        let backoff_key = format!("kong_acme:fail_backoff:{host}");
        if self.storage.get(&backoff_key).await?.is_some_and(|value| {
            std::str::from_utf8(&value)
                .ok()
                .is_some_and(|s| s.parse::<f64>().is_ok())
        }) {
            return Err(Error::Backoff);
        }
        let lock_key = format!("kong_acme:update_lock:{host}");
        let lease = Bytes::from(uuid::Uuid::new_v4().to_string());
        if !self
            .storage
            .add(&lock_key, lease.clone(), Some(LOCK_TTL))
            .await?
        {
            return Ok(());
        }
        let result = tokio::time::timeout(
            ORDER_TIMEOUT,
            self.update_locked(host, previous.as_ref(), force),
        )
        .await
        .unwrap_or(Err(Error::Timeout));
        if result.is_err()
            && !matches!(&result, Err(Error::OrderLimit))
            && self.settings.backoff > 0.0
        {
            let seconds = self.settings.backoff.min(i32::MAX as f64);
            let ttl = Duration::from_secs_f64(seconds);
            let until = (now() as f64 + seconds) as i64;
            if self
                .storage
                .set(&backoff_key, Bytes::from(until.to_string()), Some(ttl))
                .await
                .is_err()
            {
                tracing::warn!("ACME failure backoff could not be stored");
            }
        }
        if self.storage.delete(&lock_key, Some(&lease)).await.is_err() {
            tracing::warn!("ACME order lock could not be released");
        }
        result
    }

    async fn update_locked(
        &self,
        host: &str,
        previous: Option<&CertRecord>,
        force: bool,
    ) -> Result<()> {
        if !force
            && self
                .load_certificate(host)
                .await?
                .as_ref()
                .map(|record| &record.cert)
                != previous.map(|record| &record.cert)
        {
            // A different worker published a certificate while this order was waiting.
            self.cache.lock().unwrap().pop(host);
            return Ok(());
        }
        if !force && previous.is_none() && !self.reserve_dynamic_order(host) {
            return Err(Error::OrderLimit);
        }
        let account = crypto::AccountSigner::new(crypto::load_key(&self.account().await?)?)?;
        let host_owned = host.to_owned();
        let key = previous.and_then(|record| record.key.clone());
        let rsa_bits = self.settings.rsa_bits;
        let (key, csr) = tokio::task::spawn_blocking(move || {
            let key = match key {
                Some(pem) => crypto::load_key(&pem)?,
                None => crypto::generate(rsa_bits)?,
            };
            let csr = crypto::csr(&host_owned, &key)?;
            Ok::<_, Error>((crypto::pem(&key)?, csr))
        })
        .await
        .map_err(|_| Error::Key)??;
        let mut client = client::Client::new(&self.http, &self.settings, account).await?;
        let chain = client
            .order(host, &csr, &*self.storage, self.settings.chain.as_deref())
            .await?;
        let cert = std::str::from_utf8(&chain).map_err(|_| Error::Certificate)?;
        let pair = CertificatePair::from_pem(cert.as_bytes(), key.as_bytes())
            .map_err(|_| Error::Certificate)?;
        if previous.is_none() {
            let renewal = json!({"host": host, "expire_at": now() + DAY.as_secs() * 90});
            self.storage
                .set(
                    &format!("{RENEW}{host}"),
                    Bytes::from(renewal.to_string()),
                    None,
                )
                .await?;
        }
        self.storage
            .set(
                &format!("{CERT}{host}"),
                Bytes::from(json!({"cert": cert, "key": key}).to_string()),
                None,
            )
            .await?;
        self.cache.lock().unwrap().put(
            host.into(),
            CachedCertificate {
                fetched: Instant::now(),
                pair: Some(Arc::new(pair)),
            },
        );
        Ok(())
    }

    async fn renew(&self) -> Result<()> {
        let keys = self.renewal_keys().await?;
        if self
            .storage
            .set(LAST_RUN, Bytes::from(timestamp(now() as i64)), None)
            .await
            .is_err()
        {
            tracing::warn!("ACME renewal timestamp could not be stored");
        }
        for key in keys {
            if let Err(error) = self.renew_one(&key).await
                && !matches!(error, Error::Backoff)
            {
                tracing::warn!(%error, "ACME certificate renewal failed");
            }
        }
        Ok(())
    }

    async fn renewal_keys(&self) -> Result<Vec<String>> {
        let mut keys = self.storage.list(RENEW).await?;
        keys.sort_unstable();
        keys.dedup();
        Ok(keys)
    }

    async fn renew_one(&self, key: &str) -> Result<()> {
        let Some(raw) = self.storage.get(key).await? else {
            return Ok(());
        };
        let renewal: Value = serde_json::from_slice(&raw).map_err(|_| Error::Storage)?;
        let host = renewal["host"]
            .as_str()
            .filter(|host| valid_order_host(host))
            .ok_or(Error::Storage)?;
        let due = now() as f64 + self.settings.threshold;
        if renewal["expire_at"].as_f64().ok_or(Error::Storage)? > due {
            return Ok(());
        }
        let Some(record) = self.load_certificate(host).await? else {
            return self.storage.delete(key, Some(&raw)).await;
        };
        let parsed = X509::from_pem(record.cert.as_bytes());
        if let Ok(cert) = parsed
            && let Ok(threshold) = Asn1Time::from_unix(due as i64)
            && cert
                .not_after()
                .compare(&threshold)
                .is_ok_and(|order| order.is_gt())
        {
            return Ok(());
        }
        self.update(host, Some(record), false).await
    }
}

struct CertRecord {
    cert: String,
    key: Option<String>,
}

impl CertRecord {
    fn parse(bytes: &[u8]) -> Result<Self> {
        let record: Value = serde_json::from_slice(bytes).map_err(|_| Error::Storage)?;
        Ok(Self {
            cert: record["cert"].as_str().ok_or(Error::Certificate)?.into(),
            key: record["key"].as_str().map(str::to_owned),
        })
    }

    fn pair(&self) -> Result<CertificatePair> {
        let key = self.key.as_deref().ok_or(Error::Key)?;
        CertificatePair::from_pem(self.cert.as_bytes(), key.as_bytes())
            .map_err(|_| Error::Certificate)
    }
}

fn account_key(bytes: &[u8]) -> Result<String> {
    let record: Value = serde_json::from_slice(bytes).map_err(|_| Error::Storage)?;
    record["key"].as_str().map(str::to_owned).ok_or(Error::Key)
}

fn challenge_key(token: &str) -> String {
    format!("{token}#http-01")
}

fn now() -> u64 {
    std::time::UNIX_EPOCH
        .elapsed()
        .unwrap_or_default()
        .as_secs()
}

fn timestamp(seconds: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(seconds)
        .ok()
        .map_or_else(String::new, |date| {
            format!(
                "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
                date.year(),
                u8::from(date.month()),
                date.day(),
                date.hour(),
                date.minute(),
                date.second()
            )
        })
}

fn matches_domain(settings: &Settings, host: &str) -> bool {
    if !settings.ipv4
        && host.split('.').count() == 4
        && host
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    settings.any_domain
        || settings.domains.iter().any(|domain| {
            domain
                .strip_prefix('*')
                .map_or_else(|| domain == host, |suffix| host.ends_with(suffix))
        })
}

fn route_host_matches(pattern: &str, host: &str) -> bool {
    let pattern = pattern.to_ascii_lowercase();
    let pattern = if let Some(bracketed) = pattern.strip_prefix('[') {
        bracketed.split(']').next().unwrap_or(bracketed)
    } else if pattern.matches(':').count() == 1 {
        pattern.split(':').next().unwrap_or(&pattern)
    } else {
        &pattern
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if let Some(suffix) = pattern.strip_prefix('*') {
        host.ends_with(suffix)
    } else if let Some(prefix) = pattern.strip_suffix('*') {
        host.starts_with(prefix)
    } else {
        pattern == host
    }
}

fn valid_order_host(host: &str) -> bool {
    !host.is_empty() && host.len() <= 253 && !host.contains('*') && valid_plugin_host(host)
}

mod admin;

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn wildcard_orders_require_routes_and_share_a_node_budget() {
        let dicts = SharedDicts::new();
        let config = Config::parse(
            r#"
_format_version: '3.0'
services:
  - name: backend
    url: http://example.test
    routes:
      - hosts: [first.example.test, 'SECOND.example.test:443']
      - hosts: ['*.dynamic.example.test']
"#,
        )
        .unwrap();
        let settings = json!({"account_email":"a@b", "domains":["*.example.test", "explicit.example.test"], "kyorux_max_dynamic_orders_per_hour":1});
        let build = || {
            AcmeFactory::build_instance(&settings, PluginScope::default(), &dicts, Some(&config))
                .unwrap()
        };
        let first = build();
        assert!(!first.inner.can_schedule("unknown.example.test"));
        assert!(first.inner.can_schedule("first.example.test"));
        assert!(first.inner.reserve_dynamic_order("first.example.test"));
        assert!(first.inner.can_schedule("one.dynamic.example.test"));
        assert!(
            first
                .inner
                .reserve_dynamic_order("one.dynamic.example.test")
        );
        let reloaded = build();
        assert!(!reloaded.inner.can_schedule("two.dynamic.example.test"));
        assert!(
            !reloaded
                .inner
                .reserve_dynamic_order("two.dynamic.example.test")
        );
        for host in [
            "first.example.test",
            "second.example.test",
            "explicit.example.test",
        ] {
            assert!(reloaded.inner.can_schedule(host));
            assert!(reloaded.inner.reserve_dynamic_order(host));
        }
        let legacy = AcmeFactory::build_instance(
            &json!({"account_email":"a@b", "domains":["*.example.test"], "kyorux_max_dynamic_orders_per_hour":0, "kyorux_require_dynamic_route":false}),
            PluginScope::default(), &dicts, Some(&config),
        ).unwrap();
        assert!(legacy.inner.can_schedule("unknown.example.test"));
        assert!(legacy.inner.reserve_dynamic_order("unknown.example.test"));
    }

    #[tokio::test]
    async fn exact_route_hosts_do_not_consume_the_default_dynamic_budget() {
        let hosts: Vec<_> = (0..50).map(|i| format!("host{i}.example.test")).collect();
        let config = Config::parse(
            &json!({
                "_format_version": "3.0",
                "services": [{"name": "backend", "url": "http://example.test", "routes": [
                    {"hosts": hosts}, {"paths": ["/"]}
                ]}]
            })
            .to_string(),
        )
        .unwrap();
        let dicts = SharedDicts::new();
        let instance = AcmeFactory::build_instance(
            &json!({"account_email":"a@b", "domains":["*.example.test"]}),
            PluginScope::default(),
            &dicts,
            Some(&config),
        )
        .unwrap();
        for i in 0..50 {
            let host = format!("host{i}.example.test");
            assert!(instance.inner.can_schedule(&host));
            assert!(instance.inner.reserve_dynamic_order(&host));
        }
        for i in 0..50 {
            let host = format!("dynamic{i}.example.test");
            assert!(instance.inner.can_schedule(&host));
            assert!(instance.inner.reserve_dynamic_order(&host));
        }
        assert!(!instance.inner.can_schedule("next.example.test"));
        assert!(!instance.inner.reserve_dynamic_order("next.example.test"));
        assert!(instance.inner.can_schedule("host0.example.test"));
        assert!(instance.inner.reserve_dynamic_order("host0.example.test"));
    }

    #[tokio::test(start_paused = true)]
    async fn renewal_timer_first_runs_after_one_day() {
        let dicts = SharedDicts::new();
        let plugin = AcmeFactory::build_instance(
            &json!({"account_email": "a@b"}),
            PluginScope::default(),
            &dicts,
            None,
        )
        .unwrap();
        let mut tasks = RevisionTasks::default();
        plugin.init(&mut tasks).unwrap();
        let mut jobs = JoinSet::new();
        tasks.start(&mut jobs);
        let shm = dicts.get("kong");
        tokio::task::yield_now().await;
        tokio::time::advance(DAY - Duration::from_secs(1)).await;
        assert!(shm.get_bytes(LAST_RUN.as_bytes()).is_none());
        tokio::time::advance(Duration::from_secs(1)).await;
        for _ in 0..10 {
            if shm.get_bytes(LAST_RUN.as_bytes()).is_some() {
                jobs.shutdown().await;
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("ACME renewal timer did not record its first run");
    }

    #[tokio::test]
    async fn renewal_leaves_future_records_and_removes_due_records_without_certificates() {
        let dicts = SharedDicts::new();
        let plugin = AcmeFactory::build_instance(
            &json!({"account_email": "a@b"}),
            PluginScope::default(),
            &dicts,
            None,
        )
        .unwrap();
        let future = format!("{RENEW}future.test");
        let due = format!("{RENEW}orphan.test");
        for (key, host, expire_at) in [
            (&future, "future.test", now() + DAY.as_secs() * 90),
            (&due, "orphan.test", now()),
        ] {
            let record = json!({"host": host, "expire_at": expire_at});
            plugin
                .inner
                .storage
                .set(key, Bytes::from(record.to_string()), None)
                .await
                .unwrap();
        }
        plugin.inner.renew().await.unwrap();
        assert!(plugin.inner.storage.get(&future).await.unwrap().is_some());
        assert!(plugin.inner.storage.get(&due).await.unwrap().is_none());
    }

    #[test]
    fn kong_access_domain_vectors() {
        let config = json!({
            "account_email": "a@b",
            "domains": ["acme.noatld", "*.subdomain.acme.noatld", "10.42.0.42"]
        });
        let (mut settings, _) = schema::parse(&config).ok().unwrap();
        for host in [
            "acme.noatld",
            "a.subdomain.acme.noatld",
            "a.b.subdomain.acme.noatld",
            "10.42.0.42",
        ] {
            assert!(matches_domain(&settings, host), "{host}");
        }
        for host in [
            "notacme.noatld",
            "asdsubdomain.acme.noatld",
            "subdomain.acme.noatld",
        ] {
            assert!(!matches_domain(&settings, host), "{host}");
        }
        settings.any_domain = true;
        assert!(matches_domain(&settings, "any.test"));
        settings.ipv4 = false;
        assert!(!matches_domain(&settings, "10.42.0.42"));
    }
}
