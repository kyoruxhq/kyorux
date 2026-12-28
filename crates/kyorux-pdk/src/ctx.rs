use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use std::{borrow::Cow, collections::HashMap};

use bytes::Bytes;
use http::{Extensions, HeaderMap, HeaderName, HeaderValue, Method, StatusCode};

use crate::{EntityStore, SharedDict, SharedDicts};

/// Hop-by-hop and legacy proxy headers removed from upstream requests.
pub const HOP_BY_HOP_HEADERS: &[&str] = &[
    "proxy",
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Header names as interpreted by upstreams that treat both separators alike.
pub fn normalized_header_name(name: &HeaderName) -> Cow<'_, str> {
    let name = name.as_str();
    if name.contains('_') {
        Cow::Owned(name.replace('_', "-"))
    } else {
        Cow::Borrowed(name)
    }
}

/// Bounds on Lua table reads. Transport, forwarding and single request
/// header lookups use the original fields.
#[derive(Clone, Copy, Debug)]
pub struct ArgumentLimits {
    pub request_headers: usize,
    pub response_headers: usize,
    pub query: usize,
    pub post: usize,
}

impl Default for ArgumentLimits {
    fn default() -> Self {
        Self {
            request_headers: 100,
            response_headers: 100,
            query: 100,
            post: 100,
        }
    }
}

impl ArgumentLimits {
    pub fn headers(headers: &HeaderMap, max: usize) -> Cow<'_, HeaderMap> {
        if headers.len() <= max {
            return Cow::Borrowed(headers);
        }
        let mut table = HeaderMap::with_capacity(max);
        for (name, value) in headers.iter().take(max) {
            table.append(name, value.clone());
        }
        Cow::Owned(table)
    }
}

/// Incoming request as received from the client (`kong.request`). Read only.
#[derive(Debug, Clone)]
pub struct RequestInfo {
    pub method: Method,
    pub scheme: String,
    /// Host without port, lowercased.
    pub host: String,
    /// Incoming path, without query string.
    pub path: String,
    /// Raw query string, without `?`.
    pub raw_query: Option<String>,
    pub headers: HeaderMap,
    pub client_ip: IpAddr,
}

impl RequestInfo {
    /// `kong.request.get_header(name)`: first value, if valid UTF-8.
    pub fn get_header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }

    /// `kong.request.get_query_arg(name)`: first value, percent decoded.
    /// A key present without value (`?a`) returns `Some("")`.
    pub fn get_query_arg(&self, name: &str) -> Option<String> {
        let q = self.raw_query.as_deref()?;
        form_urlencoded::parse(q.as_bytes())
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.into_owned())
    }
}

/// Request that will be sent to the upstream (`kong.service.request`).
/// Starts as a copy of the client request; plugins mutate it.
#[derive(Debug, Clone)]
pub struct UpstreamRequest {
    pub(crate) body: Option<Bytes>,
    pub(crate) spilled: bool,
    pub method: Method,
    /// Replacement path bytes before URI escaping, without the query string.
    /// When absent, the proxy uses the path computed by the router.
    pub path: Option<Vec<u8>>,
    /// Explicit upstream Host override. The proxy uses the router's Host by default.
    pub host: Option<HeaderValue>,
    pub headers: HeaderMap,
    /// HTTP/1 header spelling for names added or recased by plugins.
    pub header_name_overrides: HashMap<HeaderName, String>,
    /// Raw query string sent upstream, without `?`.
    pub raw_query: Option<String>,
    /// Whether a plugin explicitly replaced or cleared the query.
    pub raw_query_replaced: bool,
}

impl UpstreamRequest {
    pub fn from_request(req: &RequestInfo) -> Self {
        Self {
            body: None,
            spilled: false,
            method: req.method.clone(),
            path: None,
            host: None,
            headers: req.headers.clone(),
            header_name_overrides: HashMap::new(),
            raw_query: req.raw_query.clone(),
            raw_query_replaced: false,
        }
    }

    /// `kong.service.request.set_header`.
    pub fn set_header(&mut self, name: HeaderName, value: HeaderValue) {
        self.headers.insert(name, value);
    }

    /// `kong.service.request.clear_header`.
    pub fn clear_header(&mut self, name: &str) {
        self.headers.remove(name);
        if let Ok(name) = HeaderName::from_bytes(name.as_bytes()) {
            self.header_name_overrides.remove(&name);
        }
    }

    /// Clear all spellings, or keep the standard spelling from trusted plugins.
    pub fn clear_header_variants(&mut self, names: &[HeaderName], aliases_only: bool) {
        if names.is_empty() {
            return;
        }
        let protected: Vec<_> = names.iter().map(normalized_header_name).collect();
        let matches = |name: &HeaderName| {
            let normalized = normalized_header_name(name);
            (!aliases_only || normalized != name.as_str()) && protected.contains(&normalized)
        };
        self.remove_matching_headers(matches);
    }

    /// Remove underscore and hyphen alternatives while retaining this name's values.
    pub fn clear_header_aliases(&mut self, keep: &HeaderName) {
        let normalized = normalized_header_name(keep);
        self.remove_matching_headers(|name| {
            name != keep && normalized_header_name(name) == normalized
        });
    }

    fn remove_matching_headers(&mut self, matches: impl Fn(&HeaderName) -> bool) {
        let remove: Vec<_> = self
            .headers
            .keys()
            .filter(|name| matches(name))
            .cloned()
            .collect();
        for name in remove {
            self.headers.remove(name);
        }
        self.header_name_overrides.retain(|name, _| !matches(name));
    }

    /// `kong.service.request.clear_query_arg`: removes every occurrence and
    /// re-serializes the remaining arguments as WHATWG `URLSearchParams` does
    /// (Kong uses `resty.ada.search.remove`), so their encoding may change.
    pub fn clear_query_arg(&mut self, name: &str) {
        let Some(q) = self.raw_query.take() else {
            return;
        };
        if q.is_empty() {
            return;
        }
        let mut out = form_urlencoded::Serializer::new(String::new());
        for (k, v) in form_urlencoded::parse(q.as_bytes()) {
            if k != name {
                out.append_pair(&k, &v);
            }
        }
        let out = out.finish();
        if !out.is_empty() {
            self.raw_query = Some(out);
        }
    }
}

/// Downstream response head. During `access`, headers set here are added to
/// the final response (`kong.response.set_header`). In `header_filter`,
/// `status` and `headers` hold the actual response.
#[derive(Debug, Clone, Default)]
pub struct ResponseHead {
    pub status: Option<StatusCode>,
    pub headers: HeaderMap,
}

impl ResponseHead {
    pub fn set_header(&mut self, name: HeaderName, value: HeaderValue) {
        self.headers.insert(name, value);
    }
}

/// Final downstream response source, as classified by `kong.response.get_source()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseSource {
    Gateway,
    Service,
}

/// Request completion data, available only during the log phase.
#[derive(Debug)]
pub struct LogContext<'a> {
    pub status: Option<StatusCode>,
    pub source: ResponseSource,
    /// Matched route name, falling back to its ID.
    pub route: Option<&'a str>,
    /// Matched service name, falling back to its host.
    pub service: Option<&'a str>,
    /// Downstream HTTP message sizes, including headers.
    pub ingress_bytes: u64,
    pub egress_bytes: u64,
    pub request_time: Duration,
    pub gateway_time: Duration,
    /// Time spent connecting to the selected upstream and waiting for response headers.
    pub upstream_time: Option<Duration>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Consumer {
    pub id: String,
    pub username: Option<String>,
    pub custom_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credential {
    pub id: String,
    pub consumer_id: Option<String>,
}

/// Authentication state (`kong.client`).
#[derive(Debug, Clone, Default)]
pub struct ClientState {
    consumer: Option<Consumer>,
    credential: Option<Credential>,
    externally_authenticated: bool,
}

impl ClientState {
    /// `kong.client.authenticate(consumer, credential)`.
    pub fn authenticate(&mut self, consumer: Option<Consumer>, credential: Option<Credential>) {
        self.consumer = consumer;
        self.credential = credential;
        self.externally_authenticated = false;
    }

    pub fn authenticate_external(&mut self, consumer: Consumer) {
        self.authenticate(Some(consumer), None);
        self.externally_authenticated = true;
    }

    pub fn is_authenticated(&self) -> bool {
        self.externally_authenticated || self.credential.is_some()
    }

    /// `kong.client.get_consumer()`.
    pub fn consumer(&self) -> Option<&Consumer> {
        self.consumer.as_ref()
    }

    /// `kong.client.get_credential()`.
    pub fn credential(&self) -> Option<&Credential> {
        self.credential.as_ref()
    }
}

/// Route selected for this request and its service, if it has one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteRef {
    pub route_id: String,
    pub service_id: Option<String>,
}

/// Per request context handed to every plugin phase.
pub struct HttpCtx {
    pub request: RequestInfo,
    pub limits: ArgumentLimits,
    pub request_id: uuid::Uuid,
    pub listener_port: u16,
    pub http_version: http::Version,
    /// Original downstream request line, without CRLF (`ngx.var.request`).
    pub request_line: Bytes,
    pub upstream: UpstreamRequest,
    pub response: ResponseHead,
    /// Final status override queued during access for a proxied response.
    pub access_response_status: Option<StatusCode>,
    /// Omit this failed guest from response filtering for its access error.
    pub failed_wasm_plugin: Option<&'static str>,
    /// Keep a copy of the response head for streaming body filters.
    pub retain_response_headers: bool,
    /// Access-phase headers kept apart from the upstream head during filtering.
    pub pending_access_headers: Option<HeaderMap>,
    /// Replay the replacement even when the incoming request body was empty.
    pub replay_replacement_body: bool,
    /// Original Service response headers, populated on demand before header filters.
    pub service_response_headers: HeaderMap,
    pub service_response_status: Option<StatusCode>,
    pub response_exited: bool,
    /// Set in header_filter to send an empty body with the filtered head.
    pub suppress_response_body: bool,
    /// Set during access to run this plugin's streaming size check.
    pub buffer_request_body: bool,
    pub response_body: crate::body::ResponseBody,
    /// Opt in during header_filter to observe response chunks. A body filter
    /// can clear this flag when it no longer needs the remaining chunks.
    pub filter_response_body: bool,
    /// A local response backed by a previously proxied response.
    pub served_from_cache: bool,
    pub client: ClientState,
    /// Filled by the router once it matches the request.
    pub route: Option<RouteRef>,
    /// Router regex captures keyed by name or decimal group number. Group 0
    /// holds the full match when the router returns captures.
    pub uri_captures: HashMap<String, String>,
    /// `kong.ctx.shared`: typed values shared by plugins within one request.
    pub shared: Extensions,
    pub trace: Option<Box<crate::tracing::Trace>>,
    entities: Arc<dyn EntityStore>,
    dicts: Arc<SharedDicts>,
}

impl HttpCtx {
    pub fn new(
        request: RequestInfo,
        entities: Arc<dyn EntityStore>,
        dicts: Arc<SharedDicts>,
    ) -> Self {
        let upstream = UpstreamRequest::from_request(&request);
        Self {
            request,
            limits: ArgumentLimits::default(),
            request_id: uuid::Uuid::nil(),
            listener_port: 0,
            http_version: http::Version::default(),
            request_line: Bytes::new(),
            upstream,
            response: ResponseHead::default(),
            access_response_status: None,
            failed_wasm_plugin: None,
            retain_response_headers: false,
            pending_access_headers: None,
            replay_replacement_body: false,
            service_response_headers: HeaderMap::new(),
            service_response_status: None,
            response_exited: false,
            suppress_response_body: false,
            buffer_request_body: false,
            response_body: Default::default(),
            filter_response_body: false,
            served_from_cache: false,
            client: ClientState::default(),
            route: None,
            uri_captures: HashMap::new(),
            shared: Extensions::new(),
            trace: None,
            entities,
            dicts,
        }
    }

    pub fn request_headers(&self) -> Cow<'_, HeaderMap> {
        ArgumentLimits::headers(&self.request.headers, self.limits.request_headers)
    }

    pub fn entity_store(&self) -> Arc<dyn EntityStore> {
        self.entities.clone()
    }

    /// `kong.db.<entity>` / `kong.cache` lookups for the active revision.
    pub fn entities(&self) -> &dyn EntityStore {
        self.entities.as_ref()
    }

    /// `ngx.shared[name]`: process wide dictionary shared by all threads.
    pub fn wasm_counters(&self) -> Arc<crate::WasmCounters> {
        self.dicts.wasm_counters()
    }

    pub fn shared_dict(&self, name: &str) -> Arc<SharedDict> {
        self.dicts.get(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(query: Option<&str>) -> RequestInfo {
        RequestInfo {
            method: Method::GET,
            scheme: "http".into(),
            host: "example.com".into(),
            path: "/".into(),
            raw_query: query.map(Into::into),
            headers: HeaderMap::new(),
            client_ip: "127.0.0.1".parse().unwrap(),
        }
    }

    #[test]
    fn query_arg_lookup_decodes_and_handles_empty() {
        let r = req(Some("apikey=a%20b&flag&x=1"));
        assert_eq!(r.get_query_arg("apikey").as_deref(), Some("a b"));
        assert_eq!(r.get_query_arg("flag").as_deref(), Some(""));
        assert_eq!(r.get_query_arg("missing"), None);
    }

    #[test]
    fn clear_query_arg_reserializes_like_url_search_params() {
        let mut up = UpstreamRequest::from_request(&req(Some("x=1&apikey=k&y=%2f&a%20b&apikey=z")));
        up.clear_query_arg("apikey");
        assert_eq!(up.raw_query.as_deref(), Some("x=1&y=%2F&a+b="));
        up.clear_query_arg("a b");
        up.clear_query_arg("x");
        up.clear_query_arg("y");
        assert_eq!(up.raw_query, None);
    }
}
