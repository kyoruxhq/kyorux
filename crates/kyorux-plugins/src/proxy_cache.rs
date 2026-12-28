//! Kong proxy-cache, using a process-local memory strategy.

mod eligibility;
mod key;
mod memory;
mod schema;

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Instant;

use async_trait::async_trait;
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use kyorux_pdk::{
    ConfigError, DefaultsProfile, Flow, HttpCtx, LocalResponse, PdkResult, PluginFactory,
    PluginInstance, PluginScope,
};
use serde_json::{Value, json};

use eligibility::{Directives, content_matches, seconds};
use memory::{Cache, Key, MAX_BODY, Response};
use schema::Config;

pub const NAME: &str = "proxy-cache";
const CACHE_STATUS: HeaderName = HeaderName::from_static("x-cache-status");
const CACHE_KEY: HeaderName = HeaderName::from_static("x-cache-key");

#[derive(Default)]
pub struct ProxyCacheFactory {
    cache: Arc<Cache>,
    defaults: DefaultsProfile,
}

#[derive(Clone)]
pub struct HeaderNames(pub HashMap<HeaderName, String>);

impl ProxyCacheFactory {
    pub fn inspect(&self, dictionary: &str, digest: &[u8; 32]) -> Option<Value> {
        let response = self.cache.inspect(dictionary, digest)?;
        let mut headers = serde_json::Map::new();
        for name in response.headers.keys() {
            let spelling = match name.as_str() {
                "x-cache-key" => "X-Cache-Key",
                "x-cache-status" => "X-Cache-Status",
                "date" => "Date",
                "content-length" | "content-type" | "connection" => name.as_str(),
                _ => response
                    .names
                    .get(name)
                    .map_or(name.as_str(), String::as_str),
            };
            let mut values = response
                .headers
                .get_all(name)
                .iter()
                .map(|value| Value::from(String::from_utf8_lossy(value.as_bytes())))
                .collect::<Vec<_>>();
            let value = if values.len() == 1 {
                values.pop().unwrap()
            } else {
                Value::Array(values)
            };
            headers.insert(spelling.to_owned(), value);
        }
        let mut result = json!({
            "status": response.status.as_u16(),
            "headers": headers,
            "body": String::from_utf8_lossy(&response.body),
            "body_len": response.body.len(),
            "timestamp": response.timestamp,
            "ttl": if response.ttl.fract() == 0.0 { json!(response.ttl as u64) } else { json!(response.ttl) },
            "version": 2,
        });
        if let Some(body) = &response.request_body {
            result["req_body"] = Value::from(String::from_utf8_lossy(body));
        }
        Some(result)
    }

    pub fn purge(&self, dictionaries: &HashSet<&str>, digest: Option<[u8; 32]>) -> bool {
        self.cache.purge(dictionaries, digest)
    }

    /// Shares the stored responses with the original factory.
    pub fn with_defaults(&self, defaults: DefaultsProfile) -> Self {
        Self {
            cache: self.cache.clone(),
            defaults,
        }
    }
}

impl PluginFactory for ProxyCacheFactory {
    fn name(&self) -> &'static str {
        NAME
    }

    fn priority(&self) -> i32 {
        100
    }

    fn version(&self) -> &'static str {
        crate::KONG_VERSION
    }

    fn build(
        &self,
        config: &Value,
        _scope: PluginScope,
    ) -> Result<Arc<dyn PluginInstance>, Vec<ConfigError>> {
        Ok(Arc::new(ProxyCache {
            config: Config::read(config, self.defaults)?,
            cache: self.cache.clone(),
        }))
    }
}

struct ProxyCache {
    config: Config,
    cache: Arc<Cache>,
}

#[derive(Clone)]
struct Candidate {
    key: Key,
    requires_shared: bool,
    request_body: Option<Bytes>,
    request_headers: HeaderMap,
    capture: Option<Capture>,
}

#[derive(Clone)]
struct Capture {
    status: StatusCode,
    headers: HeaderMap,
    names: HashMap<HeaderName, String>,
    ttl: f64,
    vary: HashMap<HeaderName, Vec<HeaderValue>>,
    body: Vec<u8>,
}

impl ProxyCache {
    fn set_status(&self, ctx: &mut HttpCtx, value: &'static str) {
        if enabled(ctx, self.config.status_header) {
            ctx.response
                .set_header(CACHE_STATUS, HeaderValue::from_static(value));
        }
    }

    fn signal(
        &self,
        ctx: &mut HttpCtx,
        key: Key,
        requires_shared: bool,
        status: &'static str,
    ) -> Flow {
        ctx.shared.insert(Candidate {
            key,
            requires_shared,
            request_body: ctx
                .upstream
                .get_raw_body(None)
                .ok()
                .filter(|body| !body.is_empty())
                .cloned(),
            request_headers: ctx.upstream.headers.clone(),
            capture: None,
        });
        self.set_status(ctx, status);
        Flow::Continue
    }
}

#[async_trait]
impl PluginInstance for ProxyCache {
    fn instrumented_phases(&self) -> kyorux_pdk::InstrumentedPhases {
        kyorux_pdk::InstrumentedPhases {
            access: true,
            header_filter: true,
        }
    }

    fn needs_request_body_for(&self, ctx: &HttpCtx) -> bool {
        self.config
            .request_method
            .iter()
            .any(|method| method == ctx.upstream.method.as_str())
            && ctx
                .request
                .headers
                .get(header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok()?.parse::<usize>().ok())
                .is_some_and(|len| len > 0 && len <= MAX_BODY)
    }

    async fn access(&self, ctx: &mut HttpCtx) -> PdkResult<Flow> {
        let config = &self.config;
        let directives = if config.cache_control {
            Directives::read(&ctx.upstream.headers)
        } else {
            Directives::default()
        };
        let method = ctx.upstream.method.as_str();
        if !config
            .request_method
            .iter()
            .any(|allowed| allowed == method)
            || directives.has(b"no-store")
            || directives.has(b"no-cache")
        {
            self.set_status(ctx, "Bypass");
            return Ok(Flow::Continue);
        }

        let authorization = key::has_authorization(ctx);
        let requires_shared =
            authorization && (config.respect_authorization || config.cache_control);
        if authorization && !ctx.client.is_authenticated() {
            self.set_status(ctx, "Bypass");
            return Ok(Flow::Continue);
        }
        let Some(digest) = key::digest(ctx, config, authorization)? else {
            self.set_status(ctx, "Bypass");
            return Ok(Flow::Continue);
        };
        let service = ctx
            .route
            .as_ref()
            .and_then(|route| route.service_id.clone());
        let key = (
            config.dictionary,
            service,
            key::storage_digest(ctx, &digest, config),
            digest,
        );
        let key_header = enabled(ctx, config.key_header)
            .then(|| HeaderValue::from_str(&key::hex(&digest)).expect("hex digest"));
        if let Some(value) = &key_header {
            ctx.response.set_header(CACHE_KEY, value.clone());
        }

        let Some(cached) = self.cache.get(&key, Instant::now()) else {
            if directives.has(b"only-if-cached") {
                return Ok(Flow::Exit(LocalResponse::error(
                    StatusCode::GATEWAY_TIMEOUT,
                    None,
                )));
            }
            return Ok(self.signal(ctx, key, requires_shared, "Miss"));
        };

        let age = seconds().saturating_sub(cached.timestamp);
        let refresh = !eligibility::vary_matches(&cached.vary, &ctx.upstream.headers)
            || requires_shared && age as f64 >= cached.ttl
            || if config.cache_control {
                let age = age as f64;
                directives
                    .request_limit("max-age")?
                    .is_some_and(|max| age > max)
                    || directives
                        .request_limit("max-stale")?
                        .is_some_and(|max| age - cached.ttl > max)
                    || directives
                        .request_limit("min-fresh")?
                        .is_some_and(|min| cached.ttl - age < min)
            } else {
                age > config.cache_ttl
            };
        if refresh {
            return Ok(self.signal(ctx, key, requires_shared, "Refresh"));
        }

        let mut response = LocalResponse::new(cached.status).with_body(cached.body.clone());
        response.headers = replay_headers(&cached.headers);
        if enabled(ctx, config.age_header) {
            response.headers.insert(header::AGE, HeaderValue::from(age));
        }
        if enabled(ctx, config.status_header) {
            response
                .headers
                .insert(CACHE_STATUS, HeaderValue::from_static("Hit"));
        }
        if let Some(value) = key_header {
            response.headers.insert(CACHE_KEY, value);
        }
        ctx.served_from_cache = true;
        Ok(Flow::Exit(response))
    }

    fn needs_service_response_headers(&self) -> bool {
        true
    }

    fn header_filter(&self, ctx: &mut HttpCtx) -> PdkResult<()> {
        let Some(status) = ctx.response.status.filter(|s| !s.is_informational()) else {
            return Ok(());
        };
        let names = ctx.shared.remove::<HeaderNames>();
        let Some(candidate) = ctx.shared.get_mut::<Candidate>() else {
            return Ok(());
        };
        let config = &self.config;
        let headers = &ctx.response.headers;
        let ttl = if candidate.requires_shared || config.cache_control {
            let directives = Directives::read(headers);
            if directives.forbids_storage()
                || candidate.requires_shared && !directives.permits_shared_reuse()
            {
                0.0
            } else if config.cache_control {
                directives.response_ttl(headers, seconds())
            } else if directives.has(b"s-maxage")
                || directives.has(b"max-age")
                || headers.contains_key(header::EXPIRES)
            {
                directives
                    .response_ttl(headers, seconds())
                    .min(config.cache_ttl as f64)
            } else {
                config.cache_ttl as f64
            }
        } else {
            config.cache_ttl as f64
        };

        let vary = eligibility::vary_values(
            headers,
            &ctx.service_response_headers,
            &ctx.upstream.headers,
            &candidate.request_headers,
        );
        if headers.contains_key(header::SET_COOKIE) && !config.cache_set_cookie
            || ttl <= 0.0
            || !config.response_code.contains(&status.as_u16())
            || !content_matches(headers, &config.content_type)
            || vary.is_none()
        {
            self.set_status(ctx, "Bypass");
            ctx.shared.remove::<Candidate>();
        } else if let Some(vary) = vary
            && ctx.request.method != Method::HEAD
            && !matches!(status, StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED)
            && !headers
                .get(header::CONTENT_LENGTH)
                .and_then(|length| length.to_str().ok()?.parse::<usize>().ok())
                .is_some_and(|length| length > MAX_BODY)
        {
            candidate.capture = Some(Capture {
                status,
                headers: stored_headers(headers),
                names: names.map_or_else(HashMap::new, |names| names.0),
                ttl,
                vary,
                body: Vec::new(),
            });
            ctx.filter_response_body = true;
        }
        Ok(())
    }

    fn after_header_filter(&self, ctx: &mut HttpCtx) {
        let Some(candidate) = ctx.shared.get_mut::<Candidate>() else {
            return;
        };
        let Some(capture) = candidate.capture.as_mut() else {
            return;
        };
        // Include Vary fields added by plugins that run later in header_filter.
        if let Some(vary) = eligibility::vary_values(
            &ctx.response.headers,
            &ctx.service_response_headers,
            &ctx.upstream.headers,
            &candidate.request_headers,
        ) {
            capture.vary = vary;
        } else {
            ctx.shared.remove::<Candidate>();
            self.set_status(ctx, "Bypass");
        }
    }

    fn body_filter(&self, ctx: &mut HttpCtx, chunk: &[u8], end: bool) -> PdkResult<()> {
        let Some(capture) = ctx
            .shared
            .get_mut::<Candidate>()
            .and_then(|c| c.capture.as_mut())
        else {
            return Ok(());
        };
        let len = capture.body.len() + chunk.len();
        if len > MAX_BODY {
            ctx.shared.remove::<Candidate>();
            ctx.filter_response_body = false;
            return Ok(());
        }
        if len > capture.body.capacity() {
            let capacity = len.max(capture.body.capacity() * 2).min(MAX_BODY);
            capture.body.reserve_exact(capacity - capture.body.len());
        }
        capture.body.extend_from_slice(chunk);
        if end {
            let candidate = ctx
                .shared
                .remove::<Candidate>()
                .expect("active cache candidate");
            let capture = candidate.capture.expect("active capture");
            let capacity = capture.body.capacity();
            self.cache.store(
                candidate.key,
                Response {
                    status: capture.status,
                    headers: capture.headers,
                    names: capture.names,
                    request_body: candidate.request_body,
                    body: Bytes::from(capture.body),
                    timestamp: seconds(),
                    ttl: capture.ttl,
                    vary: capture.vary,
                },
                capacity,
                self.config
                    .storage_ttl
                    .map_or(capture.ttl, |ttl| ttl as f64),
                Instant::now(),
            );
        }
        Ok(())
    }
}

fn enabled(ctx: &HttpCtx, configured: bool) -> bool {
    configured || ctx.upstream.headers.contains_key("kong-debug")
}

fn stored_headers(headers: &HeaderMap) -> HeaderMap {
    let mut stored = HeaderMap::new();
    for (name, value) in headers {
        if name != header::SET_COOKIE {
            // Detach cached values from any upstream read buffer.
            let mut cached = HeaderValue::from_bytes(value.as_bytes()).expect("valid header value");
            cached.set_sensitive(value.is_sensitive());
            stored.append(name.clone(), cached);
        }
    }
    stored
}

fn replay_headers(headers: &HeaderMap) -> HeaderMap {
    let mut replay = HeaderMap::new();
    for (name, value) in headers {
        if !matches!(
            name.as_str(),
            "age"
                | "x-cache-status"
                | "x-cache-key"
                | "connection"
                | "keep-alive"
                | "proxy-authenticate"
                | "proxy-authorization"
                | "te"
                | "trailer"
                | "trailers"
                | "transfer-encoding"
                | "upgrade"
                | "content-length"
                | "set-cookie"
        ) && !name.as_str().contains("ratelimit-remaining")
        {
            replay.append(name.clone(), value.clone());
        }
    }
    for token in headers
        .get_all(header::CONNECTION)
        .iter()
        .flat_map(|value| value.as_bytes().split(|&b| b == b','))
    {
        if let Ok(name) = HeaderName::from_bytes(token.trim_ascii()) {
            replay.remove(name);
        }
    }
    replay
}

#[cfg(test)]
mod tests;
