//! Process snapshots for discovery and JWKS, with separate normal and forced
//! refresh budgets. One writer owns a document until publication or cancellation.
use super::{
    Failure::{self, Unavailable},
    schema::Config,
    urls,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use http::{Request, header};
use kyorux_pdk::{
    ConfigError, PluginScope, RevisionTasks,
    client::{ClientConfig, HttpClient},
    state::{Capacity, Flights, Store},
};
use openssl::sha::{Sha256, sha256};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    sync::{
        Arc, LazyLock, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    sync::mpsc,
    time::{Instant, timeout},
};

pub(super) type Digest = [u8; 32];
const GRACE: Duration = Duration::from_secs(86400);
static DOCUMENTS: LazyLock<Store<Digest, Document>> =
    LazyLock::new(|| Store::new(128, Capacity::EvictLru));
static LIMITS: LazyLock<Store<(Digest, bool), ()>> =
    LazyLock::new(|| Store::new(2048, Capacity::Reject));
static FLIGHTS: LazyLock<Flights<Digest>> = LazyLock::new(|| Flights::new(512));
static WARNINGS: LazyLock<Store<(u64, &'static str), ()>> =
    LazyLock::new(|| Store::new(1000, Capacity::EvictLru));
static GENERATION: AtomicU64 = AtomicU64::new(1);
// Like the nginx keepalive pool, idempotent provider reads share idle
// connections across plugin instances with the same transport settings.
// shortcut: the trust store is fixed per process; key it too if reloads can change it.
static CLIENTS: LazyLock<Mutex<HashMap<(Duration, bool), HttpClient>>> =
    LazyLock::new(Mutex::default);

pub(super) struct Document {
    pub doc: Value,
    pub generation: u64,
    digest: Digest,
    at: Instant,
}

impl Document {
    fn new(doc: Value, digest: Digest, old: Option<&Self>) -> Self {
        let generation = old.filter(|v| v.digest == digest).map_or_else(
            || GENERATION.fetch_add(1, Ordering::Relaxed),
            |v| v.generation,
        );
        Self {
            doc,
            digest,
            generation,
            at: Instant::now(),
        }
    }
    fn usable(&self, c: &Config) -> bool {
        self.at.elapsed() < c.jwks_ttl + GRACE
    }
}

struct Refresh {
    key: Digest,
    discovery: bool,
    url: String,
    previous: Option<Arc<Document>>,
}

pub(super) struct Provider {
    pub c: Config,
    pub authority: Digest,
    pub instance: u64,
    transport: Digest,
    client: HttpClient,
    fresh: Option<HttpClient>,
    queue: mpsc::Sender<Refresh>,
    worker: Mutex<Option<mpsc::Receiver<Refresh>>>,
}

impl Provider {
    pub fn new(
        c: Config,
        scope: PluginScope,
        plugin_id: &str,
    ) -> Result<Arc<Self>, Vec<ConfigError>> {
        let make_client = |keepalive| {
            HttpClient::new(ClientConfig {
                keepalive,
                timeout: c.timeout,
                connect_timeout: c.timeout / 2,
                verify: c.verify,
                verify_depth: Some(3),
                ..Default::default()
            })
            .map_err(|_| {
                vec![ConfigError::new(
                    "config.ssl_verify",
                    "cannot initialize provider TLS",
                )]
            })
        };
        let client = {
            let mut clients = CLIENTS.lock().unwrap();
            match clients.get(&(c.timeout, c.verify)) {
                Some(client) => client.clone(),
                None => {
                    let client = make_client(ClientConfig::default().keepalive)?;
                    clients.insert((c.timeout, c.verify), client.clone());
                    client
                }
            }
        };
        let fresh = c
            .browser
            .as_ref()
            .map(|_| make_client(Duration::ZERO))
            .transpose()?;
        let (queue, rx) = mpsc::channel(4);
        let authority = sha256(
            json!([
                plugin_id,
                scope.service_id,
                scope.route_id,
                c.issuer,
                c.discovery_url,
                c.introspection_endpoint,
                c.client_id,
                c.client_secret,
                c.client_auth_method,
                c.verify,
                c.http_proxy.as_ref().map(|p| p.as_str()),
                c.https_proxy.as_ref().map(|p| p.as_str())
            ])
            .to_string()
            .as_bytes(),
        );
        let transport = sha256(
            &serde_json::to_vec(&(
                c.verify,
                c.http_proxy.as_ref().map(|a| a.as_str()),
                c.https_proxy.as_ref().map(|a| a.as_str()),
            ))
            .expect("serializable transport settings"),
        );
        Ok(Arc::new(Self {
            c,
            transport,
            client,
            fresh,
            authority,
            instance: GENERATION.fetch_add(1, Ordering::Relaxed),
            queue,
            worker: Mutex::new(Some(rx)),
        }))
    }

    pub fn start(self: &Arc<Self>, tasks: &mut RevisionTasks) {
        if !self.c.verify {
            tracing::warn!(
                "kyorux-oidc: ssl_verify is off, provider certificate verification disabled"
            );
        }
        if let Some(b) = &self.c.browser
            && b.redirect.is_some()
        {
            if !b.pkce {
                tracing::warn!("kyorux-oidc: PKCE disabled for authorization code flow");
            }
            if b.store.strict() {
                tracing::warn!(
                    "kyorux-oidc: SameSite=Strict can prevent the browser from returning the login cookie"
                );
            }
        }
        let Some(mut rx) = self.worker.lock().unwrap().take() else {
            return;
        };
        let provider = self.clone();
        tasks.spawn(async move {
            while let Some(job) = rx.recv().await {
                if provider.refresh(job).await.is_err() {
                    provider.warn_unavailable("refresh");
                }
            }
        });
    }

    pub fn warn_unavailable(&self, method: &'static str) {
        if WARNINGS.add((self.instance, method), (), Duration::from_secs(60)) {
            tracing::warn!(method, "kyorux-oidc: provider unavailable");
        }
    }

    pub fn wait(&self) -> Duration {
        self.c.timeout * 3 + Duration::from_secs(1)
    }

    pub async fn request(&self, url: &str, token: Option<&str>) -> Result<Bytes, Failure> {
        let response = self
            .send(
                url,
                token
                    .map(|t| [("token", t), ("token_type_hint", "access_token")])
                    .as_ref()
                    .map(|a| a.as_slice()),
                &self.client,
            )
            .await?;
        if response.status() != 200 {
            return Err(Unavailable);
        }
        Ok(response.into_body())
    }

    pub async fn post(
        &self,
        url: &str,
        params: &[(&str, &str)],
    ) -> Result<http::Response<Bytes>, Failure> {
        // The PDK retries only stale reused connections. Zero keepalive
        // guarantees a fresh socket and a single attempt even via CONNECT.
        self.send(url, Some(params), self.fresh.as_ref().ok_or(Unavailable)?)
            .await
    }

    async fn send(
        &self,
        url: &str,
        params: Option<&[(&str, &str)]>,
        client: &HttpClient,
    ) -> Result<http::Response<Bytes>, Failure> {
        let c = &self.c;
        let uri = urls::provider(url, c.verify).map_err(|_| Unavailable)?;
        let local = urls::loopback(uri.host().ok_or(Unavailable)?)
            && urls::provider(&c.issuer, c.verify)
                .ok()
                .and_then(|u| u.host().map(urls::loopback))
                .unwrap_or(false);
        let proxy = if local {
            None
        } else if uri.scheme_str() == Some("https") {
            c.https_proxy.as_ref()
        } else {
            c.http_proxy.as_ref()
        };
        let mut req = Request::builder()
            .uri(uri)
            .header(header::ACCEPT, "application/json");
        let body = if let Some(params) = params {
            req = req
                .method("POST")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
            let mut form = form_urlencoded::Serializer::new(String::new());
            form.extend_pairs(params.iter().copied());
            if c.client_auth_method == "client_secret_basic" {
                let auth = STANDARD.encode(format!(
                    "{}:{}",
                    escape(&c.client_id),
                    escape(&c.client_secret)
                ));
                let mut authorization = http::HeaderValue::from_str(&format!("Basic {auth}"))
                    .map_err(|_| Unavailable)?;
                authorization.set_sensitive(true);
                req = req.header(header::AUTHORIZATION, authorization);
            } else {
                form.append_pair("client_id", &c.client_id);
                if c.client_auth_method == "client_secret_post" {
                    form.append_pair("client_secret", &c.client_secret);
                }
            }
            Bytes::from(form.finish())
        } else {
            Bytes::new()
        };
        client
            .request_idempotent(req.body(body).map_err(|_| Unavailable)?, proxy)
            .await
            .map_err(|_| Unavailable)
    }

    fn validate_discovery(&self, doc: &Value) -> Result<(), Failure> {
        if doc["issuer"] != self.c.issuer {
            return Err(Unavailable);
        }
        for field in [
            "jwks_uri",
            "introspection_endpoint",
            "token_endpoint",
            "authorization_endpoint",
            "end_session_endpoint",
            "revocation_endpoint",
            "userinfo_endpoint",
        ] {
            if let Some(v) = doc.get(field) {
                urls::provider(v.as_str().ok_or(Unavailable)?, self.c.verify)
                    .map_err(|_| Unavailable)?;
            }
        }
        Ok(())
    }

    pub async fn endpoint(&self, jwks: bool) -> Result<String, Failure> {
        let c = &self.c;
        let (field, explicit) = if jwks {
            ("jwks_uri", &c.jwks_uri)
        } else {
            ("introspection_endpoint", &c.introspection_endpoint)
        };
        if let Some(s) = explicit {
            return Ok(s.clone());
        }
        let d = self.discovery().await?;
        d.doc[field].as_str().map(str::to_owned).ok_or(Unavailable)
    }

    pub async fn discovery(&self) -> Result<Arc<Document>, Failure> {
        let d = self.document(&self.c.discovery_url, true, false).await?;
        // Refresh validates every advertised URL before publication. The
        // transport (including ssl_verify) is in the cache key, the issuer isn't.
        if d.doc["issuer"] != self.c.issuer {
            return Err(Unavailable);
        }
        Ok(d)
    }

    pub async fn document(
        &self,
        url: &str,
        discovery: bool,
        force: bool,
    ) -> Result<Arc<Document>, Failure> {
        let c = &self.c;
        let mut hash = Sha256::new();
        hash.update(&self.transport);
        hash.update(&[u8::from(discovery)]);
        hash.update(url.as_bytes());
        let key = hash.finish();
        let previous = DOCUMENTS.get(&key);
        if !force
            && let Some(d) = &previous
            && d.at.elapsed() < c.jwks_ttl
        {
            return Ok(d.clone());
        }
        let job = Refresh {
            key,
            discovery,
            url: url.to_owned(),
            previous: previous.clone(),
        };
        if previous.as_ref().is_some_and(|d| d.usable(c)) {
            let interval = if force {
                c.refresh_interval
            } else {
                Duration::from_secs(5)
            };
            if LIMITS.add((key, force), (), interval) {
                if force {
                    if let Ok(d) = self.refresh(job).await {
                        return Ok(d);
                    }
                } else {
                    let _ = self.queue.try_send(job);
                }
            }
            return DOCUMENTS
                .get(&key)
                .or(previous)
                .filter(|d| d.usable(c))
                .ok_or(Unavailable);
        }
        self.refresh(job).await
    }

    async fn refresh(&self, job: Refresh) -> Result<Arc<Document>, Failure> {
        let key = job.key;
        let _guard = timeout(self.wait(), FLIGHTS.enter(key))
            .await
            .map_err(|_| Unavailable)?
            .ok_or(Unavailable)?;
        let current = DOCUMENTS.get(&key);
        if let Some(d) = &current
            && d.usable(&self.c)
            && job.previous.as_ref().is_none_or(|old| !Arc::ptr_eq(d, old))
        {
            return Ok(d.clone());
        }
        if job.previous.as_ref().is_none_or(|d| !d.usable(&self.c))
            && !LIMITS.add((key, false), (), Duration::from_secs(5))
        {
            return Err(Unavailable);
        }
        let raw = self.request(&job.url, None).await?;
        let doc: Value = serde_json::from_slice(&raw).map_err(|_| Unavailable)?;
        if job.discovery {
            self.validate_discovery(&doc)?;
        } else if !doc["keys"].is_array() {
            return Err(Unavailable);
        }
        let d = Arc::new(Document::new(doc, sha256(&raw), current.as_deref()));
        DOCUMENTS.compare_exchange(key, current.as_ref(), d.clone(), self.c.jwks_ttl + GRACE);
        Ok(d)
    }
}

// ngx.escape_uri, including %20 for spaces in Basic credentials.
pub(super) fn escape(s: &str) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~!'()*".contains(&b) {
            out.push(b as char);
        } else {
            write!(out, "%{b:02X}").unwrap();
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn basic_credentials_use_openresty_escaping() {
        assert_eq!(
            super::escape(" +:~_!-.*&=/'()"),
            "%20%2B%3A~_!-.*%26%3D%2F'()"
        );
    }
}
