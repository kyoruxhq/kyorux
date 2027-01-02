//! Pingora `ProxyHttp` implementation: routing, plugin phases and local
//! responses, following the order of kong/runloop/handler.lua.

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use arc_swap::ArcSwapOption;
use async_trait::async_trait;
use bytes::Bytes;
use http::{HeaderValue, Method, StatusCode, header};
use kyorux_config::{Algorithm, Uuid};
use kyorux_pdk::{
    Flow, HttpCtx, LocalResponse, LogContext, LogDetails, LogFields, PdkError, RequestInfo,
    ResponseHead, ResponseSource, RouteRef, normalized_header_name,
    tracing::{Instrumentation, Trace},
};
use kyorux_plugins::lua_function;
use kyorux_plugins::prometheus::Metrics;
use kyorux_router::RequestInfo as RouteRequest;
use pingora_core::protocols::Digest;
use pingora_core::tls::{
    ssl::SslRef,
    x509::{X509StoreContext, store::X509StoreBuilder, verify::X509VerifyParam},
};
use pingora_core::upstreams::peer::HttpPeer;
use pingora_error::{Error, ErrorSource, ErrorType, Result};
use pingora_http::authority::{RawTargetAuthority, raw_target_authority};
use pingora_http::{RequestHeader, ResponseHeader};
use pingora_proxy::{FailToProxy, ProxyHttp, Session};

use crate::LuaSidecar;
use crate::balancer::{Affinity, Attempt, Balancer, NO_PEER, Observation};
use crate::dns::DnsCache;
use crate::headers::EnabledHeaders;
use crate::node_log::{AccessLog, HttpRecord};
use crate::plugin_call::{call, call_async};
use crate::revision::{ChainEntry, Revision};
use crate::trace;
use crate::upstream::{Forwarded, VIA, build_request, escape};
use kyorux_pdk::HOP_BY_HOP_HEADERS;

use kyorux_plugins::ai::{self, BufferedProxy, RoutedService, StreamTarget};

#[derive(Clone)]
struct BufferedServiceResponse;

pub struct KyoruxProxy {
    pub(crate) limits: crate::HttpLimits,
    pub(crate) access_rules: Arc<crate::AccessRules>,
    pub(crate) allow_debug_header: bool,
    pub(crate) error_default_type: String,
    pub(crate) error_templates: Option<Arc<kyorux_pdk::errors::ErrorTemplates>>,
    pub revision: Arc<ArcSwapOption<Revision>>,
    pub(crate) access_log: AccessLog,
    pub headers: EnabledHeaders,
    pub dns: Arc<DnsCache>,
    pub(crate) metrics: Arc<Metrics>,
    pub(crate) lua_sidecar: Option<LuaSidecar>,
    pub(crate) instrumentation: Instrumentation,
    pub(crate) idle_timeout: Option<std::time::Duration>,
    pub(crate) upstream_request_id: bool,
    pub(crate) real_ip: Arc<crate::RealIp>,
    pub(crate) pre_auth_body_limit: usize,
    pub(crate) port_maps: Arc<std::collections::HashMap<u16, u16>>,
}

/// `meta._SERVER_TOKENS` (must follow `kyorux_plugins::KONG_VERSION`).
pub(crate) const SERVER_TOKENS: &str = "kong/3.9.4";
pub(crate) const DEFAULT_PRE_AUTH_BODY_LIMIT: usize = 1024 * 1024;
const VIA_HTTP2: &str = "2 kong/3.9.4";
const RING_UNAVAILABLE: ErrorType = ErrorType::CustomCode(NO_PEER, 503);
/// Kong runs response filters without pcall, so an error aborts the response.
pub(crate) const FILTER_FAILED: ErrorType = ErrorType::Custom("response filter failed");
// Preserve Pingora's previous default cap for services with direct DNS.
const DIRECT_RETRIES: u16 = 15;
const SIDECAR_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

pub struct RequestCtx {
    body_rejected: bool,
    unbuffered: bool,
    websocket: bool,
    debug_headers: bool,
    revision: Option<Arc<Revision>>,
    request_id: Uuid,
    started: Instant,
    upstream_started: Option<Instant>,
    upstream_selected: Option<Instant>,
    upstream_response: Option<Instant>,
    local_response: Option<Instant>,
    failure_status: Option<StatusCode>,
    // Keep the large plugin state out of the plugin-free request context.
    pdk: Option<Box<HttpCtx>>,
    route_id: Option<Uuid>,
    service_id: Option<Uuid>,
    route_match: Option<Arc<MatchedRoute>>,
    upstream_host_override: Option<String>,
    stream_target: Option<http::Uri>,
    preserve_host: bool,
    balancer: Option<Arc<Balancer>>,
    affinity: Affinity,
    attempt: Option<Attempt>,
    tried: Vec<usize>,
    retries_left: u16,
    upstream_status: Option<u16>,
    log_upstream: Option<SocketAddr>,
    log_connect_time: Option<Duration>,
    strip_path: bool,
    chain: Vec<Arc<ChainEntry>>,
    server_port: u16,
    delegated: bool,
    grpc_upstream: bool,
    grpc_transcoded: bool,
    remote_ip: IpAddr,
}

impl RequestCtx {
    fn finish_attempt(&mut self, observation: Observation, retry: bool) {
        if let Some(attempt) = self.attempt.take() {
            if retry {
                self.tried.push(attempt.index);
            }
            attempt.report(
                self.balancer.as_ref().expect("a balanced attempt"),
                observation,
            );
        }
    }

    fn set_affinity(
        &mut self,
        session: &Session,
        pdk: Option<&HttpCtx>,
        captures: Option<&std::collections::HashMap<String, String>>,
    ) {
        if let Some(balancer) = self.balancer.as_ref()
            && balancer.config.algorithm == Algorithm::ConsistentHashing
        {
            let req = session.req_header();
            self.affinity = Affinity::new(
                &balancer.config,
                &req.headers,
                req.raw_path(),
                self.remote_ip,
                pdk,
                captures,
                self.revision.as_ref().map_or(100, |rev| rev.limits.query),
            );
        }
    }

    fn trace(&mut self) -> Option<&mut Trace> {
        self.pdk.as_mut()?.trace.as_deref_mut()
    }

    fn log_upstream_selected(&mut self, address: SocketAddr) {
        self.log_upstream = Some(address);
        self.log_connect_time = None;
        self.upstream_status = None;
        self.upstream_response = None;
        self.upstream_selected = Some(Instant::now());
    }

    fn upstream_host(&self) -> Option<&str> {
        self.pdk
            .as_ref()
            .and_then(|pdk| pdk.upstream.host.as_ref())
            .and_then(|host| host.to_str().ok())
            .or(self.upstream_host_override.as_deref())
            .or_else(|| self.route_match.as_ref()?.upstream_host.as_deref())
    }

    fn upstream_uri(&self) -> &str {
        self.route_match
            .as_ref()
            .map_or("", |matched| matched.upstream_uri.as_str())
    }

    fn prefix(&self) -> Option<&str> {
        self.route_match
            .as_ref()?
            .matched_path
            .as_deref()
            .filter(|path| self.strip_path && *path != "/")
    }
}

impl KyoruxProxy {
    fn client_ip(&self, session: &Session) -> IpAddr {
        let peer = client_ip(session);
        self.real_ip.proxy_source(session, peer).map_or_else(
            || self.real_ip.client(peer, &session.req_header().headers),
            |source| source.ip(),
        )
    }

    fn trusted_forwarded<'a>(&self, session: &'a Session) -> Option<&'a http::HeaderMap> {
        (self.real_ip.proxy_protocol && self.real_ip.trusted(client_ip(session)))
            .then(|| &session.req_header().headers)
    }

    fn tracker(
        &self,
        session: &Session,
        h2_request: Option<u64>,
    ) -> Option<kyorux_plugins::correlation_id::Tracker> {
        let digest = session.digest()?;
        let server = *session.server_addr()?.as_inet()?;
        let requests = match h2_request {
            Some(n) => n,
            None => {
                let limit = self.limits.keepalive_requests.unwrap_or(u32::MAX);
                u64::from(limit.saturating_sub(session.get_keepalive_reuses_remaining()?)) + 1
            }
        };
        // Linux assigns each socket a unique cookie, including across descriptor reuse.
        let connection = digest
            .socket_digest
            .as_ref()?
            .socket_cookie()
            .ok()
            .filter(|&id| id != 0)
            .or_else(|| {
                let time = digest.timing_digest.iter().flatten().next()?.established_ts;
                Some(time.duration_since(std::time::UNIX_EPOCH).ok()?.as_nanos() as u64)
            })?;
        Some(kyorux_plugins::correlation_id::Tracker {
            server,
            connection,
            requests,
        })
    }

    /// Sends a local response. Headers queued by plugins with
    /// `kong.response.set_header` are added unless the response sets them.
    async fn respond(
        &self,
        session: &mut Session,
        ctx: &mut RequestCtx,
        local: LocalResponse,
        pdk: Option<&mut HttpCtx>,
    ) -> Result<()> {
        let service = pdk
            .as_ref()
            .is_some_and(|pdk| pdk.shared.get::<BufferedServiceResponse>().is_some());
        if !service
            && !ctx.chain.is_empty()
            && session
                .response_written()
                .is_none_or(|head| !is_final(head.status))
        {
            ctx.local_response = Some(Instant::now());
        }
        let mut id = Uuid::encode_buffer();
        let id = ctx.request_id.simple().encode_lower(&mut id);
        let accept = session.req_header().headers.get_all(header::ACCEPT);
        let local = if !ctx.body_rejected && is_grpc_request(session.req_header()) {
            local.for_grpc()
        } else {
            local
        };
        let (mut status, mut headers, mut body) = local.render_with_templates(
            accept.iter().filter_map(|value| value.to_str().ok()),
            id,
            self.error_templates.as_deref(),
        );
        let function = pdk.as_ref().and_then(|pdk| {
            pdk.shared
                .get::<kyorux_plugins::FunctionResponse>()
                .map(|response| (response.via, response.lambda_wait))
        });
        if self.headers.via && function.is_some_and(|(via, _)| via) {
            // The Lua handlers test ngx.var.http2 for truthiness. On HTTP/1
            // OpenResty returns an empty string, which is truthy in Lua.
            let tokens = format!("2 {SERVER_TOKENS}");
            let value = headers
                .get(header::VIA)
                .and_then(|v| v.to_str().ok())
                .map_or_else(|| tokens.clone(), |via| format!("{via}, {tokens}"));
            headers.insert(header::VIA, value.parse().expect("valid Via"));
        }
        let mut cached = false;
        if let Some(pdk) = pdk {
            // Headers queued with kong.response.set_header during access.
            merge_access_headers(&mut headers, &pdk.response.headers, service);
            // Kong runs header_filter for collected plugins, also on local responses.
            pdk.response = ResponseHead {
                status: Some(status),
                headers,
            };
            trace::header_filter(pdk, &ctx.chain)?;
            status = pdk.response.status.unwrap_or(status);
            if pdk.suppress_response_body {
                body = Bytes::new();
            } else if allows_response_body(&session.req_header().method, status) {
                let started = trace::body_start(pdk);
                if pdk.filter_response_body || pdk.response_body.enabled() {
                    body = run_body_filters(&ctx.chain, pdk, body, true)?.unwrap_or_default();
                }
                trace::body_end(pdk, started, true);
            }
            cached = pdk.served_from_cache;
            headers = std::mem::take(&mut pdk.response.headers);
        }
        let h = self.headers;
        if let Some(up) = ctx.upstream_started.filter(|_| ctx.body_rejected) {
            if h.upstream_latency {
                headers.insert(
                    "x-kong-upstream-latency",
                    HeaderValue::from(up.elapsed().as_millis() as u64),
                );
            }
            if h.proxy_latency {
                headers.insert(
                    "x-kong-proxy-latency",
                    HeaderValue::from((up - ctx.started).as_millis() as u64),
                );
            }
            if h.via {
                headers.insert(
                    header::VIA,
                    HeaderValue::from_static(if ctx.grpc_upstream { VIA_HTTP2 } else { VIA }),
                );
            }
            if h.server {
                headers.insert(header::SERVER, HeaderValue::from_static(SERVER_TOKENS));
            }
        } else if service {
            if h.upstream_latency
                && let Some((start, end)) = ctx.upstream_selected.zip(ctx.upstream_response)
            {
                headers.insert(
                    "x-kong-upstream-latency",
                    HeaderValue::from((end - start).as_millis() as u64),
                );
            }
            if h.proxy_latency
                && let Some(start) = ctx.upstream_selected
            {
                headers.insert(
                    "x-kong-proxy-latency",
                    HeaderValue::from((start - ctx.started).as_millis() as u64),
                );
            }
            if h.via {
                headers.insert(header::VIA, HeaderValue::from_static(VIA));
            }
        } else if cached {
            if h.upstream_latency {
                headers.insert(
                    "x-kong-upstream-latency",
                    http::HeaderValue::from_static("0"),
                );
            }
            if h.proxy_latency {
                let ms = ctx.started.elapsed().as_millis().to_string();
                headers.insert("x-kong-proxy-latency", ms.parse().expect("digits"));
            }
            if h.via {
                let via = format!("1.1 {SERVER_TOKENS}");
                headers.insert(header::VIA, via.parse().expect("server token"));
            }
            if h.server && !headers.contains_key(header::SERVER) {
                headers.insert(
                    header::SERVER,
                    http::HeaderValue::from_static(SERVER_TOKENS),
                );
            }
        } else {
            if h.response_latency {
                let wait = function.and_then(|(_, wait)| wait).unwrap_or_default();
                let ms = ctx
                    .started
                    .elapsed()
                    .saturating_sub(wait)
                    .as_millis()
                    .to_string();
                headers.insert("x-kong-response-latency", ms.parse().expect("digits"));
            }
            if h.server {
                headers.insert(
                    header::SERVER,
                    http::HeaderValue::from_static(SERVER_TOKENS),
                );
            } else {
                headers.remove(header::SERVER);
            }
        }
        self.debug_headers(ctx, &mut headers);
        if h.request_id {
            headers.insert("x-kong-request-id", id.parse().expect("hex id"));
        }
        headers.remove(header::TRANSFER_ENCODING);
        let mut resp = ResponseHeader::build(status, Some(headers.len() + 1))?;
        if ctx.body_rejected && status == StatusCode::PAYLOAD_TOO_LARGE {
            resp.set_reason_phrase(Some("Request Entity Too Large"))?;
        }
        for (name, value) in &headers {
            resp.append_header(name.clone(), value.clone())?;
        }
        // nginx sends no Content-Length on 1xx, 204 and 304.
        if !(status.is_informational()
            || status == StatusCode::NO_CONTENT
            || status == StatusCode::NOT_MODIFIED)
        {
            resp.insert_header(header::CONTENT_LENGTH, body.len().to_string())?;
        }
        let empty = body.is_empty() || session.req_header().method == Method::HEAD;
        if empty
            && session.req_header().version == http::Version::HTTP_2
            && resp.headers.contains_key("grpc-status")
        {
            use pingora_core::protocols::http::HttpTask;
            session
                .write_response_tasks(vec![HttpTask::Header(Box::new(resp), true)])
                .await?;
            return Ok(());
        }
        session.write_response_header(Box::new(resp), empty).await?;
        if !empty {
            session.write_response_body(Some(body), true).await?;
        }
        Ok(())
    }

    fn debug_headers(&self, ctx: &RequestCtx, headers: &mut http::HeaderMap) {
        if !ctx.debug_headers {
            return;
        }
        let Some(matched) = &ctx.route_match else {
            return;
        };
        let Some(route) = ctx
            .revision
            .as_ref()
            .and_then(|rev| rev.routes.get(&matched.route_id))
        else {
            return;
        };
        headers.insert(
            "kong-route-id",
            matched.route_id.to_string().parse().unwrap(),
        );
        if route.name != matched.route_id.to_string()
            && let Ok(value) = route.name.parse()
        {
            headers.insert("kong-route-name", value);
        }
        if let Some(id) = route.service_id {
            headers.insert("kong-service-id", id.to_string().parse().unwrap());
        }
        if let Some(name) = &route.service_name
            && let Ok(value) = name.parse()
        {
            headers.insert("kong-service-name", value);
        }
    }

    async fn respond_with_tracing(
        &self,
        session: &mut Session,
        ctx: &mut RequestCtx,
        response: LocalResponse,
    ) -> Result<()> {
        if ctx.pdk.as_ref().is_some_and(|pdk| {
            pdk.trace.is_some() || pdk.shared.get::<lua_function::Request>().is_some()
        }) {
            let mut pdk = ctx.pdk.take();
            let result = self
                .respond(session, ctx, response, pdk.as_deref_mut())
                .await;
            ctx.pdk = pdk;
            result
        } else {
            self.respond(session, ctx, response, None).await
        }
    }

    fn lua_request(&self, pdk: &mut HttpCtx, session: &Session, ctx: &RequestCtx) {
        if pdk.shared.get::<lua_function::Request>().is_some() {
            return;
        }
        let raw = session.to_h1_raw();
        let end = raw
            .iter()
            .position(|&b| b == b'\r' || b == b'\n')
            .unwrap_or(raw.len());
        pdk.request_line = raw.slice(..end);
        let peer_ip = client_ip(session);
        let client_port = session
            .client_addr()
            .and_then(|a| a.as_inet())
            .map_or(0, SocketAddr::port);
        pdk.shared.insert(lua_function::Request {
            id: ctx.request_id.simple().to_string(),
            port: ctx.server_port,
            listener_port: session
                .server_addr()
                .and_then(|a| a.as_inet())
                .map_or(0, SocketAddr::port),
            client_port,
            forwarded_client_port: self
                .real_ip
                .proxy_source(session, peer_ip)
                .map_or(client_port, |source| source.port()),
            version: session.req_header().version,
            started_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .saturating_sub(ctx.started.elapsed()),
            sni: request_sni(session).map(str::to_owned),
            forwarded_prefix: ctx.prefix().map(str::to_owned),
            peer_ip,
            trust: self.real_ip.clone(),
        });
    }

    async fn error(
        &self,
        session: &mut Session,
        ctx: &mut RequestCtx,
        status: u16,
        msg: Option<&str>,
    ) -> Result<()> {
        let status = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        self.respond_with_tracing(session, ctx, LocalResponse::error(status, msg))
            .await
    }
}

#[async_trait]
impl ProxyHttp for KyoruxProxy {
    type CTX = RequestCtx;

    fn new_ctx(&self) -> Self::CTX {
        RequestCtx {
            body_rejected: false,
            unbuffered: false,
            websocket: false,
            debug_headers: false,
            revision: self.revision.load_full(),
            request_id: Uuid::new_v4(),
            started: Instant::now(),
            upstream_started: None,
            upstream_selected: None,
            upstream_response: None,
            local_response: None,
            failure_status: None,
            pdk: None,
            route_id: None,
            service_id: None,
            route_match: None,
            upstream_host_override: None,
            stream_target: None,
            preserve_host: false,
            balancer: None,
            affinity: Affinity::default(),
            attempt: None,
            tried: Vec::new(),
            retries_left: DIRECT_RETRIES,
            upstream_status: None,
            log_upstream: None,
            log_connect_time: None,
            strip_path: false,
            chain: Vec::new(),
            server_port: 0,
            delegated: false,
            grpc_upstream: false,
            grpc_transcoded: false,
            remote_ip: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
        }
    }

    async fn early_request_filter(
        &self,
        session: &mut Session,
        _ctx: &mut Self::CTX,
    ) -> Result<()> {
        if session.as_http1().is_some() {
            crate::ingress::read_progress(None);
            session.set_read_timeout(Some(self.limits.body_deadline()));
        }
        self.metrics.request_received();
        Ok(())
    }

    async fn request_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<bool> {
        let Some(rev) = ctx.revision.as_ref() else {
            self.error(session, ctx, 503, Some("no configuration available"))
                .await?;
            return Ok(true);
        };
        if !valid_ingress(session.req_header()) {
            return Err(Error::explain(
                ErrorType::HTTPStatus(400),
                "invalid authority or transfer coding",
            ));
        }
        strip_client_identity(session.req_header_mut());
        let scheme = request_scheme(session);
        let remote_ip = self.client_ip(session);
        // Consume client nominations before plugins can set upstream headers.
        ctx.websocket = session.req_header().version == http::Version::HTTP_11
            && session
                .get_header(header::UPGRADE)
                .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"));
        strip_connection_nominations(session.req_header_mut())?;
        if ctx.websocket {
            session
                .req_header_mut()
                .insert_header(header::CONNECTION, "Upgrade")?;
            session
                .req_header_mut()
                .insert_header(header::UPGRADE, "websocket")?;
        }
        let mut h2_request = None;
        if rev.tracker {
            if session.as_http2().is_some() {
                h2_request = crate::h2_guard::Connection::get(session).map(|c| {
                    c.requests
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                        + 1
                });
            } else if session.get_keepalive_reuses_remaining().is_none() {
                // Use Pingora's existing reuse counter even without an explicit HTTP/1 limit.
                session.set_keepalive_reuses_remaining(Some(u32::MAX));
            }
        }
        let req = session.req_header();
        ctx.remote_ip = remote_ip;
        let local = session.server_addr().and_then(|a| a.as_inet()).copied();
        ctx.server_port = local.map_or(0, |addr| {
            self.port_maps
                .get(&addr.port())
                .copied()
                .unwrap_or(addr.port())
        });
        if self.limits.declared_too_large(session) {
            ctx.body_rejected = true;
            if !rev.global_logs.is_empty() {
                let (path, query) =
                    split_target(req.uri.path_and_query().map_or("/", |v| v.as_str()));
                let mut pdk = http_context(rev, req, scheme, path, query, remote_ip);
                pdk.request_id = ctx.request_id;
                pdk.http_version = req.version;
                ctx.chain.clone_from(&rev.global_logs);
                if ctx.chain.iter().any(|entry| is_lua(entry.name)) {
                    self.lua_request(&mut pdk, session, ctx);
                }
                prepare_log(ctx, &mut pdk);
                ctx.pdk = Some(pdk);
            }
            session.set_keepalive(None);
            let response = crate::ingress::rejection(session, &self.error_default_type, true);
            self.respond_with_tracing(session, ctx, response).await?;
            return Ok(true);
        }
        if self.access_rules.denies(remote_ip) {
            session.set_keepalive(None);
            let response = LocalResponse::new(StatusCode::FORBIDDEN)
                .with_header(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("text/html; charset=UTF-8"),
                )
                .with_body(crate::ingress::FORBIDDEN_HTML);
            self.respond(session, ctx, response, None).await?;
            return Ok(true);
        }
        ctx.debug_headers = self.allow_debug_header
            && (req.headers.contains_key("kong-debug") || req.headers.contains_key("kong_debug"));
        let mut rewritten = None;
        if !rev.global_rewrites.is_empty() {
            let raw = std::str::from_utf8(req.raw_path()).map_err(|_| {
                Error::explain(ErrorType::HTTPStatus(400), "invalid request target")
            })?;
            let (path, query) = split_target(raw);
            let mut pdk = http_context(rev, req, scheme, path, query, remote_ip);
            self.lua_request(&mut pdk, session, ctx);
            let mut local = None;
            for entry in &rev.global_rewrites {
                let needs_body = if session.is_body_empty() {
                    Ok(false)
                } else {
                    call(entry.name, "needs_rewrite_body", || {
                        entry.instance.needs_rewrite_body()
                    })
                };
                let result = match needs_body {
                    Ok(needs_body) => {
                        if needs_body
                            && let Some(rejection) = read_body(
                                session,
                                &mut pdk,
                                self,
                                &mut ctx.body_rejected,
                                None,
                                None,
                            )
                            .await?
                        {
                            local = Some(rejection);
                            break;
                        }
                        call_async(entry.name, "rewrite", || entry.instance.rewrite(&mut pdk)).await
                    }
                    Err(error) => Err(error),
                };
                match result {
                    Ok(Flow::Continue) => {}
                    Ok(Flow::Exit(response)) => {
                        local = Some(response);
                        break;
                    }
                    Err(error) => {
                        tracing::error!(plugin = entry.name, %error, "rewrite phase failed");
                        local = Some(plugin_error_response(&mut pdk, entry.name, &error));
                        break;
                    }
                }
            }
            if let Some(response) = local {
                ctx.chain.clone_from(&rev.global_logs);
                prepare_log(ctx, &mut pdk);
                ctx.pdk = Some(pdk);
                self.respond_with_tracing(session, ctx, response).await?;
                return Ok(true);
            }
            rewritten = Some(pdk);
        }
        let req = session.req_header();
        let raw = std::str::from_utf8(req.raw_path())
            .map_err(|_| Error::explain(ErrorType::HTTPStatus(400), "invalid request target"))?;
        let (path, query) = split_target(raw);
        let host_header = request_host(req);
        let fields = rev.router.request_fields();
        let router_start = rev.traces.then(Instant::now);
        let mut headers = Vec::new();
        if fields.headers {
            let input = rewritten
                .as_ref()
                .map_or(&req.headers, |pdk| &pdk.upstream.headers);
            headers.extend(input.iter().filter_map(|(name, value)| {
                Some((name.as_str(), std::str::from_utf8(value.as_bytes()).ok()?))
            }));
        }
        let matched = match_route(
            rev,
            &RouteRequest {
                method: rewritten
                    .as_ref()
                    .map_or(&req.method, |pdk| &pdk.upstream.method)
                    .as_str(),
                host: host_header,
                path,
                scheme,
                headers: &headers,
                raw_query: rewritten
                    .as_ref()
                    .map_or(query, |pdk| pdk.upstream.raw_query.as_deref())
                    .filter(|_| fields.query),
                source: fields
                    .source
                    .then(|| {
                        let peer = session.client_addr()?.as_inet()?;
                        Some(
                            self.real_ip
                                .proxy_source(session, peer.ip())
                                .unwrap_or_else(|| SocketAddr::new(remote_ip, peer.port())),
                        )
                    })
                    .flatten(),
                destination_ip: local
                    .filter(|_| fields.destination_ip)
                    .map(|addr| addr.ip()),
                destination_port: local.map(|_| ctx.server_port),
                sni: fields.sni.then(|| request_sni(session)).flatten(),
            },
        );
        let router_time = router_start.map(|start| (start, Instant::now()));
        let mut make_context = |exporters: Option<trace::Exporters>| {
            let mut pdk = rewritten
                .take()
                .unwrap_or_else(|| http_context(rev, req, scheme, path, query, remote_ip));
            pdk.request_id = ctx.request_id;
            pdk.listener_port = local.map_or(0, |addr| addr.port());
            pdk.http_version = req.version;
            if let Some((times, exporters)) = router_time.zip(exporters) {
                trace::begin(
                    &mut pdk,
                    session,
                    exporters.instrumentation(self.instrumentation),
                    ctx.started,
                    ctx.request_id,
                    times,
                    self.real_ip.proxy_source(session, client_ip(session)),
                );
            }
            pdk
        };
        let Some(m) = matched else {
            if !rev.global_logs.is_empty() {
                ctx.chain.clone_from(&rev.global_logs);
                let mut pdk = make_context(rev.global_exporters);
                if ctx.chain.iter().any(|e| is_lua(e.name)) {
                    self.lua_request(&mut pdk, session, ctx);
                }
                prepare_log(ctx, &mut pdk);
                ctx.pdk = Some(pdk);
            }
            self.error(
                session,
                ctx,
                404,
                Some("no Route matched with those values"),
            )
            .await?;
            return Ok(true);
        };
        let Some(route) = rev.routes.get(&m.route_id) else {
            self.error(session, ctx, 500, None).await?;
            return Ok(true);
        };
        if scheme == "http"
            && let Some(code) = route.https_redirect
        {
            let status = StatusCode::from_u16(code).expect("validated redirect status");
            let response = if status == StatusCode::UPGRADE_REQUIRED {
                LocalResponse::error(status, Some("Please use HTTPS protocol")).with_header(
                    header::UPGRADE,
                    HeaderValue::from_static("TLS/1.2, HTTP/1.1"),
                )
            } else {
                let host = host_header
                    .map(kyorux_host)
                    .unwrap_or_else(|| "localhost".into());
                let authority = if host.contains(':') {
                    format!("[{host}]")
                } else {
                    host.into_owned()
                };
                let location = HeaderValue::from_str(&format!("https://{authority}{raw}"))
                    .map_err(|_| {
                        Error::explain(ErrorType::HTTPStatus(400), "invalid redirect location")
                    })?;
                LocalResponse::new(status).with_header(header::LOCATION, location)
            };
            if !rev.global_logs.is_empty() {
                ctx.chain.clone_from(&rev.global_logs);
                let mut pdk = make_context(rev.global_exporters);
                if ctx.chain.iter().any(|e| is_lua(e.name)) {
                    self.lua_request(&mut pdk, session, ctx);
                }
                prepare_log(ctx, &mut pdk);
                ctx.pdk = Some(pdk);
            }
            self.respond_with_tracing(session, ctx, response).await?;
            return Ok(true);
        }
        if let Some(tls_only) = route.grpc_requires_tls
            && let Some(response) = grpc_route_rejection(req, scheme, tls_only)
        {
            if !rev.global_logs.is_empty() {
                ctx.chain.clone_from(&rev.global_logs);
                let mut pdk = make_context(rev.global_exporters);
                if ctx.chain.iter().any(|e| is_lua(e.name)) {
                    self.lua_request(&mut pdk, session, ctx);
                }
                prepare_log(ctx, &mut pdk);
                ctx.pdk = Some(pdk);
            }
            self.respond_with_tracing(session, ctx, response).await?;
            return Ok(true);
        }
        ctx.service_id = route.service_id;
        if route.delegated {
            ctx.delegated = true;
            ctx.retries_left = 1;
            tracing::debug!(route = %route.name, lua_sidecar = true, "delegating request");
            return Ok(false);
        }
        ctx.preserve_host = route.preserve_host;
        ctx.unbuffered = !route.request_buffering;
        if let Some(upstream) = route.service_id.and_then(|id| rev.upstreams.get(&id)) {
            ctx.balancer.clone_from(&upstream.balancer);
            ctx.grpc_upstream = upstream.grpc;
            ctx.retries_left = upstream.retries;
        }
        ctx.strip_path = route.strip_path;
        let service_id = route.service_id;
        let route_id = m.route_id;

        if route.slots.is_empty() && service_id.is_some() && rev.global_rewrites.is_empty() {
            ctx.set_affinity(session, None, m.captures.as_ref());
            ctx.route_match = Some(m);
            return Ok(false);
        }
        let captures = m.captures.clone().unwrap_or_default();
        ctx.route_match = Some(m);
        ctx.route_id = Some(route_id);
        let mut pdk = make_context(route.exporters);
        if let Some(request) = pdk.shared.get_mut::<lua_function::Request>() {
            request.forwarded_prefix = ctx.prefix().map(str::to_owned);
        }
        pdk.route = Some(RouteRef {
            route_id: route_id.to_string(),
            service_id: service_id.map(|s| s.to_string()),
        });
        pdk.uri_captures = captures;
        if route.oauth2
            && self.real_ip.trusted(if self.real_ip.proxy_protocol {
                client_ip(session)
            } else {
                remote_ip
            })
        {
            pdk.shared.insert(crate::oauth2::TrustedClient);
        }

        // Plugins are resolved one by one so that consumer-scoped configs
        // see the consumer authenticated by higher priority plugins.
        let mut local = None;
        let mut downstream_closed = false;
        for slot in &route.slots {
            let consumer = pdk
                .client
                .consumer()
                .filter(|_| !slot.no_consumer)
                .and_then(|c| Uuid::parse_str(&c.id).ok());
            let Some(entry) = slot.resolve(route_id, service_id, consumer) else {
                continue;
            };
            ctx.chain.push(entry.clone());
            if is_lua(entry.name) {
                self.lua_request(&mut pdk, session, ctx);
            }
            if entry.tracker
                && let Some(tracker) = self.tracker(session, h2_request)
            {
                pdk.shared.insert(tracker);
            }
            // Kong delays the response until downstream phases are collected.
            if local.is_some() {
                continue;
            }
            if route.grpc_transcoding && entry.name == kyorux_plugins::grpc::WEB_NAME {
                pdk.shared.insert(kyorux_plugins::grpc::RoutedPath(
                    ctx.upstream_uri().to_owned(),
                ));
            }
            if matches!(
                entry.name,
                kyorux_plugins::proxy_cache::NAME | kyorux_plugins::hmac_auth::NAME
            ) && pdk.request_line.is_empty()
            {
                let raw = session.to_h1_raw();
                let end = raw
                    .iter()
                    .position(|&b| b == b'\r' || b == b'\n')
                    .unwrap_or(raw.len());
                pdk.request_line = raw.slice(..end);
            }
            let needs_body = match call(entry.name, "needs_request_body_for", || {
                entry.instance.needs_request_body_for(&pdk)
            }) {
                Ok(needs_body) => needs_body,
                Err(error) => {
                    local = Some(plugin_error_response(&mut pdk, entry.name, &error));
                    continue;
                }
            };
            if needs_body && !(is_lua(entry.name) && session.is_body_empty()) {
                if let Some(rejection) = read_body(
                    session,
                    &mut pdk,
                    self,
                    &mut ctx.body_rejected,
                    None,
                    entry.request_body_limit.map(|limit| (entry.name, limit)),
                )
                .await?
                {
                    local = Some(rejection);
                    continue;
                }
                if entry.name == kyorux_plugins::request_termination::NAME {
                    pdk.shared
                        .insert(kyorux_plugins::request_termination::EchoRequest {
                            node_id: self.metrics.node_id(),
                            port: session
                                .server_addr()
                                .and_then(|addr| addr.as_inet())
                                .map_or(0, |addr| addr.port()),
                        });
                }
            }
            if entry.name == kyorux_plugins::aws_lambda::NAME {
                let started_at = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .saturating_sub(ctx.started.elapsed());
                let routed = pdk
                    .upstream
                    .path
                    .as_deref()
                    .unwrap_or(ctx.upstream_uri().as_bytes());
                pdk.shared.insert(kyorux_plugins::FunctionRequest {
                    id: ctx.request_id.simple().to_string(),
                    started_at,
                    version: session.req_header().version,
                    routed_path: escape(routed).into_owned(),
                });
            }
            if entry.name == ai::RESPONSE_TRANSFORMER
                && let Some(upstream) = service_id.and_then(|id| rev.upstreams.get(&id))
                && let Some(service) = routed_service(
                    session,
                    ctx,
                    &pdk,
                    upstream,
                    self.upstream_request_id,
                    self.trusted_forwarded(session),
                )?
            {
                pdk.shared.insert(service);
            }
            let span = trace::start_access(&mut pdk, entry);
            let result = if entry.may_suspend_access {
                let interruption = watch_access_interruption(session);
                tokio::select! {
                    result = call_async(entry.name, "access", || entry.instance.access(&mut pdk)) => result,
                    reason = interruption => match reason {
                        AccessInterruption::Shutdown => {
                            session.set_keepalive(None);
                            Err(PdkError::WasmPhase("plugin access cancelled during shutdown".into()))
                        }
                        AccessInterruption::Disconnected => {
                            downstream_closed = true;
                            Err(PdkError::Internal("client closed during plugin access".into()))
                        }
                    },
                }
            } else {
                call_async(entry.name, "access", || entry.instance.access(&mut pdk)).await
            };
            trace::finish_plugin(&mut pdk, span, result.as_ref().err());
            if downstream_closed {
                // Still resolve later log plugins, with the restored context.
                local = Some(LocalResponse::error(
                    StatusCode::from_u16(499).expect("client closed request"),
                    None,
                ));
                continue;
            }
            match result {
                Ok(Flow::Continue) if std::mem::take(&mut pdk.buffer_request_body) => {
                    local = read_body(
                        session,
                        &mut pdk,
                        self,
                        &mut ctx.body_rejected,
                        Some(entry),
                        None,
                    )
                    .await?;
                }
                Ok(Flow::Continue) => {}
                Ok(Flow::Exit(response)) => {
                    if !pdk.response_exited {
                        pdk.response_exited =
                            !matches!(response.body, kyorux_pdk::LocalBody::Error(_));
                    }
                    local = Some(response);
                }
                Err(e) => {
                    tracing::error!(plugin = entry.name, error = %e, "access phase failed");
                    local = Some(plugin_error_response(&mut pdk, entry.name, &e));
                }
            }
        }
        if let Some(trace) = &mut pdk.trace {
            trace.phases.access_end = Some(trace.now());
        }
        prepare_log(ctx, &mut pdk);
        if downstream_closed {
            ctx.pdk = Some(pdk);
            return Err(Error::explain(
                ErrorType::ConnectionClosed,
                "client closed during plugin access",
            )
            .into_down());
        }
        if route.ai_proxy
            && local.is_none()
            && let Some(client) = service_id
                .and_then(|id| rev.upstreams.get(&id))
                .and_then(|up| up.ai_http.as_ref())
            && let Some(prepared) = pdk.shared.remove::<BufferedProxy>()
        {
            ctx.upstream_selected = Some(Instant::now());
            let mut request = session.req_header().clone();
            let authority = prepared.target.authority().map(|a| a.as_str());
            let mut id = Uuid::encode_buffer();
            let target = upstream_target(
                pdk.upstream
                    .path
                    .as_deref()
                    .unwrap_or(ctx.upstream_uri().as_bytes()),
                pdk.upstream.raw_query.as_deref(),
                pdk.request
                    .raw_query
                    .as_deref()
                    .filter(|_| !pdk.upstream.raw_query_replaced),
            );
            build_request(
                &mut request,
                pdk.upstream.method.clone(),
                target.as_bytes(),
                &pdk.upstream.headers,
                Some(&pdk.upstream.header_name_overrides),
                &Forwarded {
                    client_ip: pdk.request.client_ip,
                    peer_ip: client_ip(session),
                    scheme: request_scheme(session),
                    host: &pdk.request.host,
                    port: ctx.server_port,
                    path: &pdk.request.path,
                    prefix: ctx.prefix(),
                    upstream_host: pdk
                        .upstream
                        .host
                        .as_ref()
                        .and_then(|host| host.to_str().ok())
                        .or(authority),
                    request_id: self
                        .upstream_request_id
                        .then(|| &*ctx.request_id.simple().encode_lower(&mut id)),
                    trusted_headers: self.trusted_forwarded(session),
                },
            )?;
            let target = target.into_owned();
            let mut uri = prepared.target.clone().into_parts();
            uri.path_and_query = request.uri.path_and_query().cloned();
            let result = match http::Uri::from_parts(uri) {
                Ok(uri) => {
                    prepared
                        .send(client, &mut pdk, uri, request.headers.clone())
                        .await
                }
                Err(_) => Err(kyorux_pdk::client::ClientError::Invalid),
            };
            local = Some(match result {
                Ok((response, upstream_status)) => {
                    ctx.upstream_response = Some(Instant::now());
                    pdk.shared.insert(BufferedServiceResponse);
                    if let Some(data) = pdk.shared.get_mut::<LogDetails>() {
                        data.upstream_uri = target;
                        data.upstream_status = upstream_status.as_str().to_owned();
                    }
                    response
                }
                Err(error) => ai::transport_error(error),
            });
        }
        if route.ai_proxy
            && service_id.is_some()
            && let Some(StreamTarget(uri)) = pdk.shared.remove::<StreamTarget>()
        {
            ctx.balancer = None;
            ctx.stream_target = Some(uri);
        }
        let local = local.or_else(|| {
            service_id.is_none().then(|| {
                LocalResponse::error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    Some("no Service found with those values"),
                )
            })
        });
        if let Some(local) = local {
            let sent = self.respond(session, ctx, local, Some(&mut pdk)).await;
            ctx.pdk = Some(pdk);
            sent?;
            return Ok(true);
        }
        ctx.grpc_transcoded = route.grpc_transcoding
            && pdk
                .shared
                .get::<kyorux_plugins::grpc::TranscodedResponse>()
                .is_some();
        if pdk.replay_replacement_body && !session.is_body_done() && !session.is_body_empty() {
            // Pingora still consumes the original body for downstream framing.
            // The request body filter sends only the replacement upstream.
            acknowledge_request_body(session).await?;
        }
        if let Some(body) = pdk.upstream.buffered_body()
            && (session.retry_buffer_truncated()
                || (ctx.grpc_transcoded || pdk.replay_replacement_body)
                    && !body.is_empty()
                    && session.as_mut().is_body_empty())
        {
            crate::replay::install(session, body.clone());
        }
        ctx.set_affinity(session, Some(&pdk), Some(&pdk.uri_captures));
        ctx.pdk = Some(pdk);
        Ok(false)
    }

    async fn request_body_filter(
        &self,
        session: &mut Session,
        body: &mut Option<Bytes>,
        end: bool,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        if session.as_http2().is_some() {
            crate::ingress::read_progress((!end).then(|| self.limits.body_deadline()));
        }
        // Count ingress bytes, not replayed chunks or a plugin's replacement.
        // An error aborts the upstream body writer before it can emit EOF.
        if session.body_bytes_read() > self.limits.body && !session.was_upgraded() {
            ctx.body_rejected = true;
            ctx.retries_left = 0;
            session.set_keepalive(None);
            return Err(Error::new(ErrorType::HTTPStatus(413)).into_down());
        }
        if let Some(data) = ctx.pdk.as_ref().and_then(|p| p.upstream.buffered_body()) {
            *body = Some(if end { data.clone() } else { Bytes::new() });
        } else if ctx.unbuffered && !end && body.as_ref().is_some_and(|chunk| !chunk.is_empty()) {
            // With proxy_request_buffering off, forwarding part of an
            // unfinished upload rules out replay even if it fits Pingora's
            // retry buffer. A complete body in the first read can retry.
            ctx.retries_left = 0;
        }
        Ok(())
    }

    async fn upstream_peer(
        &self,
        session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> Result<Box<HttpPeer>> {
        if ctx.delegated {
            let sidecar = self
                .lua_sidecar
                .as_ref()
                .expect("delegation requires a sidecar");
            let started = Instant::now();
            let Ok(Some(addr)) = tokio::time::timeout(
                SIDECAR_CONNECT_TIMEOUT,
                self.dns.resolve(&sidecar.host, sidecar.port),
            )
            .await
            else {
                return Err(Error::explain(
                    ErrorType::HTTPStatus(502),
                    "Lua sidecar name resolution failed",
                ));
            };
            if self.access_log.enabled() {
                ctx.log_upstream_selected(addr);
            }
            let mut peer = HttpPeer::new(addr, false, String::new());
            peer.options.connection_timeout =
                Some(SIDECAR_CONNECT_TIMEOUT.saturating_sub(started.elapsed()));
            let service = ctx
                .service_id
                .and_then(|id| ctx.revision.as_ref()?.upstreams.get(&id));
            let default = Duration::from_secs(60);
            peer.options.read_timeout = Some(service.map_or(default, |up| up.read_timeout));
            peer.options.write_timeout = Some(service.map_or(default, |up| up.write_timeout));
            return Ok(Box::new(peer));
        }
        let service_id = ctx
            .service_id
            .ok_or_else(|| Error::explain(ErrorType::InternalError, "no service selected"))?;
        let up = ctx
            .revision
            .as_ref()
            .and_then(|rev| rev.upstreams.get(&service_id))
            .ok_or_else(|| Error::explain(ErrorType::InternalError, "unknown service"))?;
        let selecting = ctx
            .pdk
            .as_ref()
            .and_then(|p| p.shared.get::<LogDetails>())
            .map(|_| Instant::now());
        let mut tracing_ctx = ctx.pdk.as_mut().and_then(|pdk| pdk.trace.as_deref_mut());
        let attempt_start = tracing_ctx.as_ref().map(|trace| trace.now());
        let (mut hostname, port, tls) = ctx.stream_target.as_ref().map_or_else(
            || (up.host.as_str(), up.port, up.tls),
            |uri| {
                let tls = uri.scheme_str() == Some("https");
                (
                    uri.host().unwrap_or_default().trim_matches(['[', ']']),
                    uri.port_u16().unwrap_or(if tls { 443 } else { 80 }),
                    tls,
                )
            },
        );
        let mut selected = None;
        let addr = if let Some(balancer) = &ctx.balancer {
            let attempt = balancer
                .select(
                    &self.dns,
                    ctx.affinity.hash,
                    &mut ctx.tried,
                    tracing_ctx.as_deref_mut(),
                )
                .await;
            let Some(attempt) = attempt else {
                trace::attempt(tracing_ctx, attempt_start, None, hostname);
                return Err(Error::new(RING_UNAVAILABLE));
            };
            let addr = attempt.address();
            let attempt = selected.insert(attempt);
            hostname = balancer
                .config
                .host_header
                .as_deref()
                .or_else(|| balancer.srv_host(attempt))
                .unwrap_or_else(|| balancer.target_host(attempt));
            if !ctx.preserve_host {
                let host = hostname;
                let default_port = if up.tls { 443 } else { 80 };
                let host = if host.parse::<std::net::Ipv6Addr>().is_ok() {
                    format!("[{host}]")
                } else {
                    host.to_owned()
                };
                ctx.upstream_host_override = Some(if addr.port() == default_port {
                    host
                } else {
                    format!("{host}:{}", addr.port())
                });
            }
            addr
        } else {
            let resolved = self
                .dns
                .resolve_traced(hostname, port, tracing_ctx.as_deref_mut())
                .await;
            let Some(addr) = resolved else {
                trace::attempt(tracing_ctx, attempt_start, None, hostname);
                return Err(Error::explain(
                    ErrorType::HTTPStatus(503),
                    "name resolution failed",
                ));
            };
            if !ctx.preserve_host {
                ctx.upstream_host_override = (addr.port() != port).then(|| {
                    let default_port = if tls { 443 } else { 80 };
                    if addr.port() == default_port {
                        hostname.to_owned()
                    } else {
                        format!("{hostname}:{}", addr.port())
                    }
                });
            }
            addr
        };
        trace::attempt(tracing_ctx, attempt_start, Some(addr), hostname);
        if let Some(selecting) = selecting
            && let Some(data) = ctx
                .pdk
                .as_mut()
                .and_then(|p| p.shared.get_mut::<LogDetails>())
        {
            let start = data.started_at * 1_000_000 + (selecting - ctx.started).as_nanos() as u64;
            let latency = selecting.elapsed();
            data.tries.push(serde_json::json!({"ip":addr.ip().to_string(),"port":addr.port(),
                "balancer_start":start/1_000_000,"balancer_start_ns":start,
                "balancer_latency":latency.as_millis() as u64,"balancer_latency_ns":latency.as_nanos() as u64}));
        }
        let name = if tls {
            tls_name(
                ctx.upstream_host()
                    .filter(|host| !host.is_empty())
                    .unwrap_or(hostname),
            )
        } else {
            hostname
        };
        if name.is_empty() {
            return Err(Error::explain(
                ErrorType::HTTPStatus(502),
                "empty upstream TLS name",
            ));
        }
        let mut peer = HttpPeer::new(addr, tls, name.to_owned());
        // Pingora 0.9.1 strips these fields from a clone of the downstream
        // head before upstream_request_filter. Avoid ten empty removals on
        // small, clean requests. Keep nomination and upgrade checks enabled.
        let headers = &session.req_header().headers;
        if headers.len() <= 8 && session.as_http1().is_some() {
            peer.options.http_upstream_request_policy.strip_hop_by_hop =
                headers.keys().any(|name| {
                    HOP_BY_HOP_HEADERS.contains(&name.as_str())
                        || matches!(
                            name.as_str(),
                            "proxy-authenticate" | "proxy-authorization" | "http2-settings"
                        )
                });
        }
        peer.options.idle_timeout = self.idle_timeout;
        if tls {
            peer.client_cert_key = up.client_certificate.clone();
            let verify = up.tls_verify.unwrap_or(false);
            peer.options.verify_cert = verify;
            peer.options.verify_hostname = verify;
            if verify {
                peer.options.ca = up.tls_roots.clone();
                let depth = up.tls_verify_depth;
                let exact_name = name.contains('_').then(|| name.to_owned());
                if depth.is_some() || exact_name.is_some() {
                    peer.options.upstream_tls_handshake_complete_hook =
                        Some(Arc::new(move |ssl| {
                            let allowed = ssl.verified_chain().is_some_and(|chain| {
                                // The leaf and trust anchor do not count toward the limit.
                                depth.is_none_or(|depth| {
                                    chain.len().saturating_sub(2) <= usize::from(depth)
                                }) && exact_name.as_deref().is_none_or(|name| {
                                    verify_exact_tls_name(ssl, name) == Some(true)
                                })
                            });
                            Some(Arc::new(allowed))
                        }));
                }
            }
        }
        peer.options.connection_timeout = Some(up.connect_timeout);
        peer.options.read_timeout = Some(up.read_timeout);
        peer.options.write_timeout = Some(up.write_timeout);
        peer.group_key = up.tls_pool_key;
        if up.grpc {
            peer.options.set_http_version(2, 2);
        }
        if tls && let Some(connector) = &up.http_tls {
            crate::upstream_tls::configure_peer(&mut peer, connector, up.connect_timeout);
        }
        ctx.attempt = selected;
        if self.access_log.enabled() {
            ctx.log_upstream_selected(addr);
        } else if !ctx.chain.is_empty() {
            ctx.upstream_selected = Some(Instant::now());
        }
        Ok(Box::new(peer))
    }

    fn fail_to_connect(
        &self,
        _session: &mut Session,
        _peer: &HttpPeer,
        ctx: &mut Self::CTX,
        mut error: Box<Error>,
    ) -> Box<Error> {
        if matches!(
            error.etype(),
            ErrorType::InvalidCert | ErrorType::TLSHandshakeFailure
        ) {
            tracing::warn!(%error, "upstream TLS handshake failed");
        }
        record_failure(ctx, &error);
        if self.access_log.enabled() {
            ctx.upstream_status = Some(if upstream_timeout(&error) { 504 } else { 502 });
        }
        if ctx.attempt.is_some() || ctx.grpc_upstream {
            let retry = ctx.retries_left > 0;
            ctx.finish_attempt(transport_observation(&error), retry);
            error.set_retry(retry);
        } else if ctx.retries_left == 0 {
            error.set_retry(false);
        }
        ctx.retries_left = ctx.retries_left.saturating_sub(1);
        error
    }

    fn error_while_proxy(
        &self,
        peer: &HttpPeer,
        session: &mut Session,
        error: Box<Error>,
        ctx: &mut Self::CTX,
        client_reused: bool,
    ) -> Box<Error> {
        let failed_before_headers =
            error.esource() == &ErrorSource::Upstream && ctx.upstream_response.is_none();
        if failed_before_headers {
            record_failure(ctx, &error);
        }
        let mut error = error.more_context(format!("Peer: {peer}"));
        let replayable_method = session.req_header().method.is_idempotent()
            && ctx
                .pdk
                .as_ref()
                .is_none_or(|pdk| pdk.upstream.method.is_idempotent());
        if !replayable_method || session.as_ref().retry_buffer_truncated() {
            error.set_retry(false);
        } else if !ctx.delegated
            && ctx.service_id.is_some()
            && failed_before_headers
            && matches!(
                error.etype(),
                ErrorType::ConnectionClosed | ErrorType::ReadTimedout
            )
            && session.response_written().is_none()
            && (session.is_body_empty()
                || session.is_body_done() && session.as_ref().get_retry_buffer().is_some())
        {
            // Kong can retry when a fresh upstream closes or times out
            // before sending headers and the full request is replayable.
            error.set_retry(true);
        } else {
            error.retry.decide_reuse(client_reused);
        }
        let balanced = ctx.attempt.is_some();
        if ctx.retries_left == 0
            || balanced
                && (ctx.upstream_status.is_some() || error.esource() != &ErrorSource::Upstream)
        {
            error.set_retry(false);
        }
        if error.retry() {
            ctx.retries_left -= 1;
            if balanced {
                ctx.finish_attempt(transport_observation(&error), true);
            }
        }
        if self.access_log.enabled() && failed_before_headers {
            ctx.upstream_status = Some(if upstream_timeout(&error) { 504 } else { 502 });
        }
        error
    }

    async fn connected_to_upstream(
        &self,
        _session: &mut Session,
        reused: bool,
        peer: &HttpPeer,
        #[cfg(unix)] _fd: std::os::fd::RawFd,
        #[cfg(windows)] _sock: std::os::windows::io::RawSocket,
        digest: Option<&Digest>,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        if self.access_log.enabled() {
            ctx.log_connect_time = ctx.upstream_selected.map(|start| {
                if reused {
                    Duration::ZERO
                } else {
                    start.elapsed()
                }
            });
        }
        if let Some(trace) = ctx.trace() {
            trace::connected(trace);
        }
        if peer.options.upstream_tls_handshake_complete_hook.is_some()
            && digest
                .and_then(|digest| digest.ssl_digest.as_ref())
                .and_then(|ssl| ssl.extension.get::<bool>())
                != Some(&true)
        {
            tracing::warn!(sni = %peer.sni, "upstream TLS name or depth check failed");
            return Err(Error::explain(
                ErrorType::HTTPStatus(502),
                "upstream TLS name or depth check failed",
            ));
        }
        Ok(())
    }

    async fn upstream_request_filter(
        &self,
        session: &mut Session,
        upstream_request: &mut RequestHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        if session.as_http2().is_some() && !session.is_body_done() {
            let timeout = self.limits.body_deadline();
            if ctx.unbuffered || ctx.grpc_upstream || ctx.delegated {
                crate::ingress::read_progress(Some(timeout));
            } else {
                // This runs after upstream protocol and authority selection.
                // Kong normally buffers this body before writing upstream, so
                // upstream backpressure cannot exhaust the client read budget.
                crate::replay::time_h2_reads(session, timeout);
            }
        }
        if ctx.delegated {
            return forward_to_sidecar(
                upstream_request,
                client_ip(session),
                ctx.server_port,
                request_scheme(session),
            );
        }
        let expect_continue = session.as_http1().is_some() && expects_continue(session);
        if expect_continue && !session.is_body_done() {
            session.write_continue_response().await?;
        }
        let req = session.req_header();
        if ctx.grpc_upstream && upstream_request.version != http::Version::HTTP_2 {
            return Err(Error::explain(
                ErrorType::HTTPStatus(502),
                "gRPC upstream did not negotiate HTTP/2",
            )
            .into_up());
        }
        let pdk = ctx.pdk.as_ref();
        let raw;
        let host;
        let (request_path, original_query, request_host, client_ip) = if let Some(pdk) = pdk {
            let request = &pdk.request;
            (
                request.path.as_str(),
                request.raw_query.as_deref(),
                request.host.as_str(),
                request.client_ip,
            )
        } else {
            raw = String::from_utf8_lossy(req.raw_path());
            host = request_host(req).map(kyorux_host).unwrap_or_default();
            let (path, query) = split_target(&raw);
            (path, query, host.as_ref(), ctx.remote_ip)
        };
        let upstream = pdk.map(|pdk| &pdk.upstream);
        let path = upstream.and_then(|up| up.path.as_deref()).unwrap_or({
            if ctx.grpc_upstream {
                request_path.as_bytes()
            } else {
                ctx.route_match
                    .as_ref()
                    .map_or(b"".as_slice(), |matched| matched.upstream_uri.as_bytes())
            }
        });
        let query = upstream.map_or(original_query, |up| up.raw_query.as_deref());
        let original_query = original_query.filter(|_| {
            !upstream.is_some_and(|up| up.raw_query_replaced)
                && !(ctx.grpc_transcoded && query.is_none())
        });
        let target = upstream_target(path, query, original_query);
        if self.headers.upstream_latency || self.headers.proxy_latency {
            ctx.upstream_started = Some(Instant::now());
        }

        let mut request_id_buffer = Uuid::encode_buffer();
        build_request(
            upstream_request,
            upstream.map_or(&req.method, |up| &up.method).clone(),
            target.as_bytes(),
            upstream.map_or(&req.headers, |up| &up.headers),
            upstream.map(|up| &up.header_name_overrides),
            &Forwarded {
                client_ip,
                peer_ip: self::client_ip(session),
                scheme: request_scheme(session),
                host: request_host,
                port: ctx.server_port,
                path: request_path,
                prefix: ctx.prefix(),
                upstream_host: ctx.upstream_host(),
                request_id: self
                    .upstream_request_id
                    .then(|| &*ctx.request_id.simple().encode_lower(&mut request_id_buffer)),
                trusted_headers: self.trusted_forwarded(session),
            },
        )?;
        if expect_continue {
            // The upstream can begin reading the body immediately.
            upstream_request.remove_header(&header::EXPECT);
        }
        if ctx.websocket {
            upstream_request.insert_header(header::CONNECTION, "keep-alive, Upgrade")?;
            upstream_request.insert_header(header::UPGRADE, "websocket")?;
        }
        if ctx.grpc_upstream || ctx.grpc_transcoded {
            if ctx.grpc_upstream {
                upstream_request.remove_header(&header::CONNECTION);
            }
            let headers = upstream.map_or(&req.headers, |up| &up.headers);
            if headers
                .get_all(header::TE)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .flat_map(|v| v.split(','))
                .any(|v| v.trim() == "trailers")
            {
                upstream_request.insert_header(header::TE, "trailers")?;
            }
            if req.version == http::Version::HTTP_2 {
                if let Some(via) = headers.get(header::VIA).and_then(|v| v.to_str().ok()) {
                    upstream_request.insert_header(header::VIA, format!("{via}, {VIA_HTTP2}"))?;
                } else {
                    upstream_request.insert_header(header::VIA, VIA_HTTP2)?;
                }
            }
        }
        if let Some(data) = upstream.and_then(|up| up.buffered_body()) {
            upstream_request.remove_header(&header::TRANSFER_ENCODING);
            upstream_request.remove_header(&header::EXPECT);
            upstream_request.insert_header(header::CONTENT_LENGTH, data.len().to_string())?;
        }
        if let Some(data) = ctx
            .pdk
            .as_mut()
            .and_then(|p| p.shared.get_mut::<LogDetails>())
        {
            data.upstream_uri = String::from_utf8_lossy(upstream_request.raw_path()).into_owned();
        }
        Ok(())
    }

    async fn response_filter(
        &self,
        session: &mut Session,
        upstream_response: &mut ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        if upstream_response.status == StatusCode::SWITCHING_PROTOCOLS
            && session.is_upgrade(upstream_response) == Some(true)
        {
            // An upgraded connection has no HTTP request body. The upstream
            // peer's read timeout still bounds a silent tunnel.
            session.set_read_timeout(None);
        }
        if ctx.delegated {
            if self.access_log.enabled() && is_final(upstream_response.status) {
                ctx.upstream_status = Some(upstream_response.status.as_u16());
                ctx.upstream_response = Some(Instant::now());
            }
            return Ok(());
        }
        let response = std::mem::replace(
            upstream_response,
            http::Response::new(()).into_parts().0.into(),
        );
        let mut reason = response
            .get_reason_phrase()
            .filter(|phrase| Some(*phrase) != response.status.canonical_reason())
            .map(str::to_owned);
        if let Some(pdk) = ctx.pdk.as_mut()
            && ctx
                .chain
                .iter()
                .any(|entry| entry.name == kyorux_plugins::proxy_cache::NAME)
        {
            let names = response
                .case_header_iter()
                .filter_map(|(name, _)| {
                    let bytes = name.as_slice();
                    let key = http::HeaderName::from_bytes(bytes).ok()?;
                    Some((key, std::str::from_utf8(bytes).ok()?.to_owned()))
                })
                .collect();
            pdk.shared
                .insert(kyorux_plugins::proxy_cache::HeaderNames(names));
        }
        let mut parts: http::response::Parts = response.into();
        let upstream_status = parts.status;
        let informational = upstream_status.is_informational();
        let mut empty_replacement = None;
        if is_final(parts.status) {
            if let Some(data) = ctx
                .pdk
                .as_mut()
                .and_then(|p| p.shared.get_mut::<LogDetails>())
            {
                if !data.upstream_status.is_empty() {
                    data.upstream_status.push_str(", ");
                }
                data.upstream_status.push_str(parts.status.as_str());
            }
            if self.access_log.enabled() || ctx.attempt.is_some() {
                ctx.upstream_status = Some(parts.status.as_u16());
            }
            if self.access_log.enabled() || !ctx.chain.is_empty() {
                ctx.upstream_response = Some(Instant::now());
            }
        }
        if let Some(pdk) = ctx.pdk.as_mut() {
            if !informational
                && ctx
                    .chain
                    .iter()
                    .any(|entry| entry.needs_service_response_headers)
            {
                pdk.service_response_headers.clone_from(&parts.headers);
                pdk.service_response_status = Some(parts.status);
            }
            let pending = pdk
                .pending_access_headers
                .get_or_insert_with(|| std::mem::take(&mut pdk.response.headers));
            merge_access_headers(&mut parts.headers, pending, true);
            let empty = parts
                .headers
                .get(header::CONTENT_LENGTH)
                .is_some_and(|v| v == "0");
            pdk.response = ResponseHead {
                status: Some(
                    pdk.access_response_status
                        .filter(|_| !informational)
                        .unwrap_or(parts.status),
                ),
                headers: std::mem::take(&mut parts.headers),
            };
            trace::header_filter(pdk, &ctx.chain)?;
            let empty = if ctx.grpc_upstream && ctx.grpc_transcoded && pdk.response_body.enabled() {
                pdk.response.headers.contains_key("grpc-status")
            } else {
                empty
            };
            let status = pdk.response.status.unwrap_or(parts.status);
            let changed = status != upstream_status;
            let newly_bodyless = changed && status_has_no_payload(status);
            let from_bodyless = changed && status_has_no_payload(upstream_status);
            if changed && (pdk.access_response_status.is_some() || newly_bodyless || from_bodyless)
            {
                reason = None;
            }
            parts.status = status;
            if newly_bodyless {
                pdk.suppress_response_body = true;
                pdk.response.headers.remove(header::TRANSFER_ENCODING);
                pdk.response.headers.remove(header::TRAILER);
                pdk.response.headers.remove(header::CONTENT_LENGTH);
                if status == StatusCode::RESET_CONTENT {
                    pdk.response
                        .headers
                        .insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
                }
            } else if pdk.suppress_response_body {
                pdk.response.headers.remove(header::TRANSFER_ENCODING);
                pdk.response.headers.remove(header::TRAILER);
                pdk.response
                    .headers
                    .insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
                reason = None;
            } else if allows_response_body(&session.req_header().method, parts.status) {
                if from_bodyless {
                    pdk.response.headers.remove(header::TRANSFER_ENCODING);
                    pdk.response.headers.remove(header::TRAILER);
                    pdk.response
                        .headers
                        .insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
                }
                if empty || from_bodyless {
                    // Pingora can complete an empty body in the header task.
                    // A rewritten 205 can also receive a zero-length chunked EOF.
                    let started = trace::body_start(pdk);
                    if pdk.filter_response_body || pdk.response_body.enabled() {
                        empty_replacement = run_body_filters(&ctx.chain, pdk, Bytes::new(), true)?
                            .filter(|b| !b.is_empty());
                    }
                    trace::body_end(pdk, started, true);
                    pdk.suppress_response_body |= from_bodyless;
                    if let Some(body) = &empty_replacement {
                        pdk.response
                            .headers
                            .insert(header::CONTENT_LENGTH, HeaderValue::from(body.len()));
                    }
                } else if pdk.response_body.enabled() {
                    pdk.response.headers.remove(header::CONTENT_LENGTH);
                    pdk.response.headers.insert(
                        header::TRANSFER_ENCODING,
                        HeaderValue::from_static("chunked"),
                    );
                }
            }
            parts.headers = std::mem::take(&mut pdk.response.headers);
        }
        if !informational {
            ctx.affinity.apply_cookie(&mut parts.headers);
        }
        // Proxied responses (kong/runloop/handler.lua header_filter).
        let h = self.headers;
        let headers = &mut parts.headers;
        self.debug_headers(ctx, headers);
        if h.upstream_latency || h.proxy_latency {
            let now = Instant::now();
            let up = ctx.upstream_started.unwrap_or(now);
            if h.upstream_latency {
                let ms = (now - up).as_millis().to_string();
                headers.insert("x-kong-upstream-latency", ms.parse().expect("digits"));
            }
            if h.proxy_latency {
                let ms = (up - ctx.started).as_millis().to_string();
                headers.insert("x-kong-proxy-latency", ms.parse().expect("digits"));
            }
        }
        if h.via {
            let via = if ctx.grpc_upstream {
                headers
                    .get(header::VIA)
                    .and_then(|v| v.to_str().ok())
                    .map_or_else(
                        || HeaderValue::from_static(VIA_HTTP2),
                        |upstream| {
                            HeaderValue::from_str(&format!("{upstream}, {VIA_HTTP2}"))
                                .expect("valid Via")
                        },
                    )
            } else {
                HeaderValue::from_static(VIA)
            };
            headers.insert(header::VIA, via);
        }
        if h.request_id {
            let mut id = Uuid::encode_buffer();
            let id = ctx.request_id.simple().encode_lower(&mut id);
            headers.insert("x-kong-request-id", id.parse().expect("hex id"));
        }
        if let Some(pdk) = ctx.pdk.as_mut()
            && pdk.retain_response_headers
        {
            pdk.response.headers = headers.clone();
        }
        // A response built from Parts uses the same canonical HTTP/1 spelling
        // as appending normalized HeaderNames to a case-preserving response.
        *upstream_response = parts.into();
        if let Some(reason) = reason {
            upstream_response.set_reason_phrase(Some(&reason))?;
        }
        if let Some(body) = empty_replacement {
            session
                .write_response_header(Box::new(upstream_response.clone()), false)
                .await?;
            session.write_response_body(Some(body), true).await?;
        }
        Ok(())
    }

    fn response_body_filter(
        &self,
        _session: &mut Session,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut RequestCtx,
    ) -> Result<Option<Duration>> {
        if let Some(pdk) = ctx.pdk.as_mut() {
            let started = trace::body_start(pdk);
            if pdk.suppress_response_body {
                *body = None;
            } else if pdk.filter_response_body || pdk.response_body.enabled() {
                *body = run_body_filters(
                    &ctx.chain,
                    pdk,
                    body.take().unwrap_or_default(),
                    end_of_stream,
                )?;
            }
            trace::body_end(pdk, started, end_of_stream);
        }
        Ok(None)
    }

    async fn response_trailer_filter(
        &self,
        _session: &mut Session,
        trailers: &mut http::HeaderMap,
        ctx: &mut RequestCtx,
    ) -> Result<Option<Bytes>> {
        if ctx.grpc_upstream
            && ctx.grpc_transcoded
            && let Some(pdk) = ctx.pdk.as_mut()
            && pdk.response_body.enabled()
        {
            pdk.shared
                .insert(kyorux_plugins::grpc::ResponseTrailers(std::mem::take(
                    trailers,
                )));
            let started = trace::body_start(pdk);
            let body = if pdk.suppress_response_body {
                None
            } else {
                run_body_filters(&ctx.chain, pdk, Bytes::new(), true)?
            };
            trace::body_end(pdk, started, true);
            return Ok(Some(body.unwrap_or_default()));
        }
        Ok(None)
    }

    // Pingora's default summaries include the raw target. Keep the final
    // diagnostic in fail_to_proxy and record retries without request data.
    fn suppress_error_log(&self, _: &Session, _: &Self::CTX, _: &Error) -> bool {
        true
    }

    fn suppress_proxy_warn_log(
        &self,
        _: &Session,
        ctx: &Self::CTX,
        error: &Error,
        reason: pingora_proxy::ProxyWarnLogContext,
    ) -> bool {
        tracing::warn!(kind = ?error.etype(), ?reason, lua_sidecar = ctx.delegated, "proxy attempt failed");
        true
    }

    async fn fail_to_proxy(
        &self,
        session: &mut Session,
        e: &Error,
        ctx: &mut Self::CTX,
    ) -> FailToProxy {
        if ctx.body_rejected {
            ctx.failure_status = Some(StatusCode::PAYLOAD_TOO_LARGE);
            if session
                .response_written()
                .is_none_or(|head| !is_final(head.status))
            {
                let response = crate::ingress::rejection(session, &self.error_default_type, false);
                if self
                    .respond_with_tracing(session, ctx, response)
                    .await
                    .is_err()
                {
                    abort_response(session, ctx).await;
                }
            }
            return FailToProxy {
                error_code: 413,
                can_reuse_downstream: false,
            };
        }
        if e.etype() == &FILTER_FAILED {
            abort_response(session, ctx).await;
            return FailToProxy {
                error_code: 0,
                can_reuse_downstream: false,
            };
        }
        // nginx closes a stalled HTTP/1 upload without sending an upstream error page.
        if e.esource() == &ErrorSource::Downstream
            && e.etype() == &ErrorType::ReadTimedout
            && session.as_ref().as_http2().is_none()
        {
            ctx.failure_status = Some(StatusCode::REQUEST_TIMEOUT);
            return FailToProxy {
                error_code: 408,
                can_reuse_downstream: false,
            };
        }
        let (code, msg) = match e.etype() {
            &RING_UNAVAILABLE => (503, Some(NO_PEER)),
            _ if ctx.delegated && e.esource() != &ErrorSource::Downstream => (502, None),
            ErrorType::HTTPStatus(503) => (503, Some("name resolution failed")),
            ErrorType::HTTPStatus(code) => (*code, None),
            ErrorType::ConnectTimedout
            | ErrorType::TLSHandshakeTimedout
            | ErrorType::ReadTimedout
            | ErrorType::WriteTimedout => (504, None),
            _ => match e.esource() {
                ErrorSource::Upstream => (502, None),
                ErrorSource::Downstream => (0, None),
                _ => (500, None),
            },
        };
        if code > 0 {
            ctx.failure_status = StatusCode::from_u16(code).ok();
            if code >= 500 {
                tracing::error!(kind = ?e.etype(), code, lua_sidecar = ctx.delegated, "failed to proxy");
            } else {
                tracing::info!(kind = ?e.etype(), code, "failed to proxy");
            }
            if session
                .response_written()
                .is_none_or(|head| !is_final(head.status))
            {
                if let Some(pdk) = ctx.pdk.as_mut()
                    && let Some(headers) = pdk.pending_access_headers.take()
                {
                    pdk.response.headers = headers;
                    pdk.response_body = Default::default();
                    pdk.suppress_response_body = false;
                    pdk.filter_response_body = false;
                }
                let req = session.req_header();
                let sent = if ctx.grpc_upstream
                    && e.esource() == &ErrorSource::Upstream
                    && is_grpc_request(req)
                {
                    let status = StatusCode::from_u16(code).expect("upstream failure status");
                    let accept = req
                        .headers
                        .get(header::ACCEPT)
                        .and_then(|v| v.to_str().ok());
                    let response = if let Some(accept) =
                        accept.filter(|v| !v.starts_with("application/grpc"))
                    {
                        let mime = kyorux_pdk::errors::response_type([accept]);
                        LocalResponse::error(status, None)
                            .with_header(header::CONTENT_TYPE, HeaderValue::from_static(mime))
                    } else {
                        LocalResponse::new(status)
                            .with_body(kyorux_pdk::errors::default_message(code).into_owned())
                    };
                    self.respond_with_tracing(session, ctx, response).await
                } else if self.error_templates.is_some() {
                    let status = StatusCode::from_u16(code).expect("proxy failure status");
                    let response =
                        crate::ingress::error_page(session, &self.error_default_type, status, msg);
                    self.respond_with_tracing(session, ctx, response).await
                } else {
                    self.error(session, ctx, code, msg).await
                };
                if sent.is_err_and(|e| e.etype() == &FILTER_FAILED) {
                    abort_response(session, ctx).await;
                }
            }
        } else {
            // nginx records an interrupted downstream request as 499 before a final response.
            ctx.failure_status = StatusCode::from_u16(499).ok();
        }
        FailToProxy {
            error_code: code,
            can_reuse_downstream: false,
        }
    }

    async fn logging(&self, session: &mut Session, error: Option<&Error>, ctx: &mut Self::CTX) {
        if ctx.attempt.is_some() {
            let upstream_error = error.filter(|e| e.esource() == &ErrorSource::Upstream);
            let observation = match (upstream_error, ctx.upstream_status) {
                (Some(e), _) if upstream_timeout(e) => Some(Observation::Timeout),
                (Some(e), _)
                    if matches!(
                        e.etype(),
                        ErrorType::ReadError | ErrorType::WriteError | ErrorType::ConnectionClosed
                    ) =>
                {
                    Some(Observation::TcpFailure)
                }
                (_, Some(504)) => Some(Observation::Timeout),
                (_, Some(code)) => Some(Observation::Status(code)),
                _ => None,
            };
            if let Some(observation) = observation {
                ctx.finish_attempt(observation, false);
            } else {
                ctx.attempt = None;
            }
        }
        if self.access_log.enabled() {
            let downstream = session.as_ref();
            let client = self.client_ip(session);
            let status = downstream
                .response_written()
                .filter(|head| is_final(head.status))
                .map(|head| head.status)
                .or(ctx.failure_status)
                .unwrap_or(StatusCode::from_u16(499).expect("client closed request"));
            self.access_log.http(HttpRecord {
                session: downstream,
                log_fields: ctx
                    .pdk
                    .as_ref()
                    .and_then(|pdk| pdk.shared.get::<LogFields>()),
                client: Some(client),
                status,
                body_bytes: downstream.body_bytes_sent(),
                kong_id: Some(ctx.request_id),
                admin_route: None,
                error_page: ctx.body_rejected,
                elapsed: ctx.started.elapsed(),
                upstream: ctx.log_upstream,
                upstream_status: ctx.upstream_status,
                upstream_elapsed: ctx.upstream_selected.map(|start| start.elapsed()),
                upstream_connect: ctx.log_connect_time,
                upstream_header: ctx
                    .upstream_selected
                    .zip(ctx.upstream_response)
                    .map(|(start, header)| header.saturating_duration_since(start)),
            });
        }
        let Some(pdk) = ctx.pdk.as_mut().filter(|_| !ctx.chain.is_empty()) else {
            return;
        };
        let now = Instant::now();
        let route = ctx
            .revision
            .as_ref()
            .and_then(|rev| rev.routes.get(&ctx.route_id?));
        let response = session
            .response_written()
            .filter(|head| is_final(head.status));
        let filter_failed = error.is_some_and(|e| e.etype() == &FILTER_FAILED);
        let source = if (response.is_some() || filter_failed)
            && ctx.upstream_response.is_some()
            && ctx.local_response.is_none()
        {
            ResponseSource::Service
        } else {
            ResponseSource::Gateway
        };
        if let Some(head) = response
            && (pdk.shared.get::<LogDetails>().is_some()
                || ctx
                    .chain
                    .iter()
                    .any(|entry| entry.needs_log_response_headers))
        {
            pdk.response.headers.clone_from(&head.headers);
        }
        if let Some(data) = pdk.shared.get_mut::<LogDetails>() {
            data.receive_ms = ctx
                .upstream_response
                .map_or(0, |t| (now - t).as_millis() as u64);
            data.tls = session
                .digest()
                .and_then(|d| d.ssl_digest.as_ref())
                .map(|tls| {
                    serde_json::json!({
                        "version":tls.version, "cipher":tls.cipher,"client_verify":"NONE"
                    })
                });
        }
        let lambda_wait = pdk
            .shared
            .get::<kyorux_plugins::FunctionResponse>()
            .and_then(|r| r.lambda_wait);
        let log = LogContext {
            status: response.map(|head| head.status).or(ctx.failure_status),
            source,
            route: route.map(|route| route.name.as_str()),
            service: route.and_then(|route| route.service_name.as_deref()),
            ingress_bytes: (session.to_h1_raw().len() + session.body_bytes_read()) as u64,
            egress_bytes: (response.map_or(0, response_head_size) + session.body_bytes_sent())
                as u64,
            request_time: now - ctx.started,
            gateway_time: (ctx.upstream_selected.or(ctx.local_response).unwrap_or(now)
                - ctx.started)
                .saturating_sub(lambda_wait.unwrap_or_default()),
            upstream_time: ctx
                .upstream_selected
                .map(|start| ctx.upstream_response.or(ctx.local_response).unwrap_or(now) - start)
                .or(lambda_wait),
        };
        trace::redact_request_url(pdk);
        if let Some(trace) = &mut pdk.trace {
            trace.finish_request(
                log.status.map(|status| status.as_u16()),
                route
                    .and_then(|route| route.trace_route.as_deref())
                    .unwrap_or(""),
            );
        }
        for entry in &ctx.chain {
            let name = entry.name;
            if let Ok(Some(task)) = call(name, "log", || entry.instance.log_task(pdk, &log)) {
                tokio::task::spawn_blocking(move || {
                    let _ = call(name, "log", task);
                });
            }
        }
    }
}

fn record_failure(ctx: &mut RequestCtx, error: &Error) {
    if let Some(trace) = ctx.trace() {
        let code = if upstream_timeout(error) { 504 } else { 502 };
        trace::failed(trace, code, "failed");
    }
    if let Some(data) = ctx
        .pdk
        .as_mut()
        .and_then(|p| p.shared.get_mut::<LogDetails>())
    {
        let code = if upstream_timeout(error) { 504 } else { 502 };
        if !data.upstream_status.is_empty() {
            data.upstream_status.push_str(", ");
        }
        data.upstream_status.push_str(&code.to_string());
        if let Some(attempt) = data.tries.last_mut() {
            attempt["state"] = "failed".into();
            attempt["code"] = code.into();
        }
    }
}

fn upstream_target<'a>(
    path: &'a [u8],
    query: Option<&str>,
    original_query: Option<&str>,
) -> Cow<'a, str> {
    let mut target = escape(path);
    let query = query.unwrap_or_default();
    let had_trailing_question_mark =
        original_query.is_some_and(|original| original.is_empty() || original.ends_with('?'));
    if !query.is_empty() || had_trailing_question_mark {
        let target = target.to_mut();
        target.push('?');
        target.push_str(query);
    }
    target
}

fn routed_service(
    session: &Session,
    ctx: &RequestCtx,
    pdk: &HttpCtx,
    upstream: &crate::revision::Upstream,
    upstream_request_id: bool,
    trusted_headers: Option<&http::HeaderMap>,
) -> Result<Option<RoutedService>> {
    let target = upstream_target(
        pdk.upstream
            .path
            .as_deref()
            .unwrap_or(ctx.upstream_uri().as_bytes()),
        pdk.upstream.raw_query.as_deref(),
        pdk.request.raw_query.as_deref(),
    );
    let scheme = if upstream.tls { "https" } else { "http" };
    let host = &upstream.host;
    let host = if host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    let Ok(uri) = format!("{scheme}://{host}:{}{target}", upstream.port).parse() else {
        return Ok(None);
    };
    let mut request = session.req_header().clone();
    let mut id = Uuid::encode_buffer();
    build_request(
        &mut request,
        pdk.upstream.method.clone(),
        target.as_bytes(),
        &pdk.upstream.headers,
        Some(&pdk.upstream.header_name_overrides),
        &Forwarded {
            client_ip: pdk.request.client_ip,
            peer_ip: client_ip(session),
            scheme: request_scheme(session),
            host: &pdk.request.host,
            port: ctx.server_port,
            path: &pdk.request.path,
            prefix: ctx.prefix(),
            upstream_host: pdk
                .upstream
                .host
                .as_ref()
                .and_then(|host| host.to_str().ok())
                .or_else(|| ctx.upstream_host()),
            request_id: upstream_request_id
                .then(|| &*ctx.request_id.simple().encode_lower(&mut id)),
            trusted_headers,
        },
    )?;
    Ok(Some(RoutedService {
        uri,
        headers: request.headers.clone(),
    }))
}

fn is_lua(name: &str) -> bool {
    matches!(name, "pre-function" | "post-function")
}

fn http_context(
    rev: &Revision,
    req: &RequestHeader,
    scheme: &str,
    path: &str,
    query: Option<&str>,
    client_ip: IpAddr,
) -> Box<HttpCtx> {
    let host = request_host(req).map(kyorux_host).unwrap_or_default();
    let info = RequestInfo {
        method: req.method.clone(),
        scheme: scheme.into(),
        host: host.into_owned(),
        path: path.into(),
        raw_query: query.map(str::to_owned),
        headers: req.headers.clone(),
        client_ip,
    };
    let mut ctx = Box::new(HttpCtx::new(info, rev.entities.clone(), rev.dicts.clone()));
    ctx.limits = rev.limits;
    ctx
}

fn discard_plugin_output(pdk: &mut HttpCtx) {
    // Discard staged output. Request state, including any moved-out
    // buffers, stays available to later phases for logging.
    pdk.response = ResponseHead::default();
    pdk.access_response_status = None;
    pdk.response_body = Default::default();
    pdk.suppress_response_body = false;
    pdk.filter_response_body = false;
    pdk.response_exited = false;
    pdk.served_from_cache = false;
    pdk.buffer_request_body = false;
}

fn plugin_error_response(
    pdk: &mut HttpCtx,
    plugin: &'static str,
    error: &PdkError,
) -> LocalResponse {
    if matches!(error, PdkError::WasmPhase(_) | PdkError::WasmPoolExhausted) {
        // A failed guest must not rewrite its own error. Other plugins can
        // still add headers such as CORS or observe the gateway response.
        pdk.failed_wasm_plugin = Some(plugin);
    }
    if pdk.failed_wasm_plugin.is_some() || matches!(error, PdkError::PluginPanicked) {
        discard_plugin_output(pdk);
    }
    if matches!(error, PdkError::WasmPoolExhausted) {
        LocalResponse::error(
            StatusCode::SERVICE_UNAVAILABLE,
            Some("The gateway is busy, please try again later"),
        )
    } else {
        LocalResponse::error(StatusCode::INTERNAL_SERVER_ERROR, None)
    }
}

fn prepare_log(ctx: &RequestCtx, pdk: &mut HttpCtx) {
    if ctx.chain.iter().any(|entry| entry.needs_log_serialization) {
        let started_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .saturating_sub(ctx.started.elapsed());
        pdk.shared.insert(LogDetails {
            id: ctx.request_id.simple().to_string(),
            port: ctx.server_port,
            started_at: started_at.as_millis() as u64,
            upstream_uri: ctx.upstream_uri().to_owned(),
            ..Default::default()
        });
    }
}

enum AccessInterruption {
    Shutdown,
    Disconnected,
}

async fn watch_access_interruption(session: &mut Session) -> AccessInterruption {
    // HTTP/1 cannot watch for a disconnect while its body is unread.
    // Avoid consuming streaming uploads just to monitor the connection.
    let watch_close = session.as_http1().is_none() || session.is_body_done();
    if watch_close {
        session.set_pipelining_enabled(true);
    }
    loop {
        if session.is_process_shutting_down() {
            return AccessInterruption::Shutdown;
        }
        let closed = async {
            if !watch_close {
                std::future::pending::<()>().await;
            } else if let Some(stream) = session.watch_h2_stream_close() {
                let _ = stream.await;
            } else {
                let _ = session.read_body_or_idle(true).await;
            }
        };
        // Pingora exposes the shutdown flag on the session. Poll it while
        // access waits so cancellation is within the existing grace period.
        tokio::select! {
            _ = closed => return AccessInterruption::Disconnected,
            _ = tokio::time::sleep(Duration::from_millis(100)) => {}
        }
    }
}

async fn read_body(
    session: &mut Session,
    pdk: &mut HttpCtx,
    proxy: &KyoruxProxy,
    body_rejected: &mut bool,
    check: Option<&ChainEntry>,
    plugin_limit: Option<(&'static str, usize)>,
) -> Result<Option<LocalResponse>> {
    let check_size = |pdk: &mut HttpCtx, size| {
        check.and_then(|entry| {
            call(entry.name, "request_body_filter", || {
                entry.instance.request_body_filter(pdk, size)
            })
            .unwrap_or_else(|error| Some(plugin_error_response(pdk, entry.name, &error)))
        })
    };
    let too_large = |pdk: &mut HttpCtx, size: u64| {
        if let Some((plugin, limit)) = plugin_limit {
            if size > limit as u64 {
                tracing::error!(plugin, limit, "buffered request exceeds plugin body limit");
                discard_plugin_output(pdk);
            }
            pdk.failed_wasm_plugin = Some(plugin);
        }
        LocalResponse::error(StatusCode::PAYLOAD_TOO_LARGE, None)
    };
    if let Some(data) = pdk.upstream.buffered_body() {
        if plugin_limit.is_some_and(|(_, limit)| data.len() > limit) {
            return Ok(Some(too_large(pdk, data.len() as u64)));
        }
        return Ok(check_size(pdk, session.body_bytes_read()));
    }
    let limit = if pdk.client.is_authenticated() {
        proxy.limits.body
    } else {
        proxy.pre_auth_body_limit.min(proxy.limits.body)
    };
    let limit = plugin_limit.map_or(limit, |(_, plugin_limit)| limit.min(plugin_limit));
    if let Some(size) = session
        .get_header(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok()?.parse::<u64>().ok())
        .filter(|n| *n > limit as u64)
    {
        session.set_keepalive(None);
        return Ok(Some(too_large(pdk, size)));
    }
    acknowledge_request_body(session).await?;
    session.enable_retry_buffering();
    let mut data = bytes::BytesMut::new();
    while let Some(chunk) = if session.as_http2().is_some() {
        tokio::time::timeout(proxy.limits.body_deadline(), session.read_request_body())
            .await
            .map_err(|_| {
                Error::explain(ErrorType::ReadTimedout, "reading request body").into_down()
            })??
    } else {
        session.read_request_body().await?
    } {
        let size = data.len() + chunk.len();
        if size > proxy.limits.body {
            session.set_keepalive(None);
            *body_rejected = true;
            return Ok(Some(crate::ingress::rejection(
                session,
                &proxy.error_default_type,
                false,
            )));
        }
        if let Some(rejection) = check_size(pdk, size) {
            session.set_keepalive(None);
            return Ok(Some(rejection));
        }
        if size > limit {
            session.set_keepalive(None);
            return Ok(Some(too_large(pdk, size as u64)));
        }
        data.extend_from_slice(&chunk);
    }
    pdk.upstream.load_body(data.freeze());
    Ok(None)
}

async fn acknowledge_request_body(session: &mut Session) -> Result<()> {
    if expects_continue(session) {
        session.write_continue_response().await?;
    }
    Ok(())
}

fn expects_continue(session: &Session) -> bool {
    session
        .get_header(header::EXPECT)
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"100-continue"))
}

/// Close the HTTP/1 connection or reset the HTTP/2 stream so the client cannot
/// mistake the response for a complete one. Kong logs the status it would have sent.
async fn abort_response(session: &mut Session, ctx: &mut RequestCtx) {
    ctx.failure_status = ctx.pdk.as_ref().and_then(|pdk| pdk.response.status);
    session.as_downstream_mut().shutdown().await;
}

fn run_body_filters(
    chain: &[Arc<ChainEntry>],
    pdk: &mut HttpCtx,
    chunk: Bytes,
    end: bool,
) -> Result<Option<Bytes>> {
    if !pdk.response_body.begin(chunk, end) {
        return Ok(None);
    }
    for entry in chain {
        if pdk.failed_wasm_plugin == Some(entry.name) {
            continue;
        }
        let data = pdk
            .response_body
            .get_raw_body()
            .cloned()
            .unwrap_or_default();
        let eof = end || pdk.response_body.finished();
        let status = pdk.response.status;
        if let Err(e) = call(entry.name, "body_filter", || {
            entry.instance.body_filter(pdk, &data, eof)
        })
        .and_then(std::convert::identity)
        {
            if matches!(e, PdkError::PluginPanicked) {
                pdk.response.status = pdk.response.status.or(status);
            }
            tracing::error!(plugin = entry.name, error = %e, "body_filter failed");
            return Err(Error::new(FILTER_FAILED));
        }
    }
    if end {
        pdk.filter_response_body = false;
    }
    Ok(pdk.response_body.finish(end))
}

// Local response fields take precedence, while access overrides upstream
// fields. Set-Cookie is always additive and cannot be comma-folded.
fn merge_access_headers(headers: &mut http::HeaderMap, pending: &http::HeaderMap, proxied: bool) {
    fn replace(headers: &mut http::HeaderMap, name: &http::HeaderName, value: &HeaderValue) {
        if headers.try_insert(name.clone(), value.clone()).is_err() {
            // HeaderMap reserves space before looking for an existing key.
            // Free the original slot when replacing at the map's capacity.
            headers.remove(name);
            headers.insert(name, value.clone());
        }
    }

    // Avoid hashing each name again to retrieve its only value.
    if pending.len() == pending.keys_len() {
        for (name, value) in pending {
            if name == header::SET_COOKIE {
                headers.append(name, value.clone());
            } else if proxied || !headers.contains_key(name) {
                replace(headers, name, value);
            }
        }
        return;
    }
    for name in pending.keys() {
        let cookie = name == header::SET_COOKIE;
        if !cookie && !proxied && headers.contains_key(name) {
            continue;
        }
        let mut values = pending.get_all(name).into_iter();
        if !cookie && let Some(first) = values.next() {
            replace(headers, name, first);
        }
        for value in values {
            headers.append(name, value.clone());
        }
    }
}

fn status_has_no_payload(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::NO_CONTENT | StatusCode::RESET_CONTENT | StatusCode::NOT_MODIFIED
    )
}

fn allows_response_body(method: &Method, status: StatusCode) -> bool {
    method != Method::HEAD
        && !status.is_informational()
        && !matches!(status, StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED)
}

fn transport_observation(error: &Error) -> Observation {
    if upstream_timeout(error) {
        Observation::Timeout
    } else {
        Observation::TcpFailure
    }
}

fn upstream_timeout(error: &Error) -> bool {
    matches!(
        error.etype(),
        ErrorType::ConnectTimedout
            | ErrorType::TLSHandshakeTimedout
            | ErrorType::ReadTimedout
            | ErrorType::WriteTimedout
    )
}

// Pingora validates wire syntax and reconciles framing before this hook.
// The engine only supports a single chunked transfer coding on HTTP/1.1.
fn valid_ingress(req: &RequestHeader) -> bool {
    let mut hosts = req.headers.get_all(header::HOST).iter();
    if let Some(host) = hosts.next() {
        let Ok(authority) = http::uri::Authority::try_from(host.as_bytes()) else {
            return false;
        };
        let host = authority.host();
        let has_port = authority.as_str().len() != host.len();
        if hosts.next().is_some()
            || host.is_empty()
            || authority.as_str().contains('@')
            || (has_port && authority.port_u16().is_none())
        {
            return false;
        }
    } else if req.version == http::Version::HTTP_11 {
        return false;
    }
    let mut encodings = req.headers.get_all(header::TRANSFER_ENCODING).iter();
    encodings.next().is_none_or(|value| {
        value.as_bytes().eq_ignore_ascii_case(b"chunked")
            && encodings.next().is_none()
            && !req.headers.contains_key(header::CONTENT_LENGTH)
    })
}

// Discard client assertions before routing, plugin lookup and delegation.
// OpenResty also recognizes underscore spellings of dashed field names.
fn strip_client_identity(req: &mut RequestHeader) {
    let reserved: Vec<_> = req
        .headers
        .keys()
        .filter(|name| {
            let normalized = normalized_header_name(name);
            normalized.starts_with("x-consumer-")
                || matches!(
                    normalized.as_ref(),
                    "x-credential-identifier" | "x-anonymous-consumer" | "x-authenticated-groups"
                )
                || (normalized != name.as_str()
                    && matches!(
                        normalized.as_ref(),
                        "x-forwarded-for"
                            | "x-forwarded-host"
                            | "x-forwarded-port"
                            | "x-forwarded-proto"
                            | "x-forwarded-path"
                            | "x-forwarded-prefix"
                            | "x-real-ip"
                    ))
        })
        .cloned()
        .collect();
    for name in reserved {
        req.remove_header(&name);
    }
}

fn strip_connection_nominations(req: &mut RequestHeader) -> Result<()> {
    if !req.headers.contains_key(header::CONNECTION) {
        return Ok(());
    }
    let bad_request = |message| Error::explain(ErrorType::HTTPStatus(400), message);
    let mut nominated = Vec::new();
    for token in req
        .headers
        .get_all(header::CONNECTION)
        .iter()
        .flat_map(|v| v.as_bytes().split(|b| *b == b','))
        .map(|token| token.trim_ascii())
        .filter(|token| !token.is_empty())
    {
        // Keep Pingora's nomination limit and protected fields at ingress.
        if nominated.len() == 9 {
            return Err(bad_request("too many Connection header nominations"));
        }
        let name = http::HeaderName::from_bytes(token)
            .map_err(|_| bad_request("invalid token nominated by the Connection header"))?;
        if matches!(
            name.as_str(),
            "host" | "x-forwarded-for" | "x-forwarded-host" | "x-forwarded-proto"
        ) {
            return Err(bad_request(
                "protected header nominated by the Connection header",
            ));
        }
        nominated.push(name);
    }
    for name in &nominated {
        if name != header::CONTENT_LENGTH && name != header::TRANSFER_ENCODING {
            req.remove_header(name);
        }
    }
    req.remove_header(&header::CONNECTION);
    Ok(())
}

fn forward_to_sidecar(
    req: &mut RequestHeader,
    client: IpAddr,
    port: u16,
    scheme: &str,
) -> Result<()> {
    for &name in HOP_BY_HOP_HEADERS {
        req.remove_header(name);
    }
    // Pingora pools the stream before checking idle timeouts. Avoid stale sockets on Lua reload.
    req.insert_header("Connection", "close")?;

    let client = client.to_string();
    let mut xff = Vec::new();
    if let Some(value) = req.headers.get("x-forwarded-for") {
        xff.extend_from_slice(value.as_bytes());
        xff.extend_from_slice(b", ");
    }
    xff.extend_from_slice(client.as_bytes());
    req.insert_header("X-Forwarded-For", xff)?;
    req.insert_header("X-Real-IP", client)?;
    req.insert_header("X-Forwarded-Proto", scheme.to_owned())?;
    req.insert_header("X-Forwarded-Port", port.to_string())?;
    if let Some(host) = request_host(req).map(kyorux_host) {
        req.insert_header("X-Forwarded-Host", host.into_owned())?;
    } else {
        req.remove_header("x-forwarded-host");
    }
    let target = req.raw_path();
    let path_and_query = match raw_target_authority(target) {
        RawTargetAuthority::Absolute { path_and_query, .. } => path_and_query,
        _ => target,
    };
    let path = path_and_query
        .split(|&byte| byte == b'?')
        .next()
        .unwrap_or_default();
    let path = if path.is_empty() { b"/" } else { path };
    req.insert_header("X-Forwarded-Path", path.to_vec())?;
    // Let Kong compute the prefix from the route it selects.
    req.remove_header("x-forwarded-prefix");
    Ok(())
}

fn is_final(status: StatusCode) -> bool {
    !status.is_informational() || status == StatusCode::SWITCHING_PROTOCOLS
}

fn response_head_size(response: &ResponseHeader) -> usize {
    // HTTP/1.x status line and the terminating blank line.
    b"HTTP/1.1 200 \r\n\r\n".len()
        + response.get_reason_phrase().map_or(0, str::len)
        + response
            .headers
            .iter()
            .map(|(name, value)| name.as_str().len() + value.as_bytes().len() + 4)
            .sum::<usize>()
}

struct MatchedRoute {
    route_id: Uuid,
    upstream_uri: String,
    upstream_host: Option<String>,
    matched_path: Option<String>,
    captures: Option<HashMap<String, String>>,
}

impl From<kyorux_router::RouteMatch<'_>> for MatchedRoute {
    fn from(route: kyorux_router::RouteMatch<'_>) -> Self {
        Self {
            route_id: route.route_id,
            upstream_uri: route.upstream_uri,
            upstream_host: route.upstream_host,
            matched_path: route.matched_path,
            captures: route.captures,
        }
    }
}

struct CachedMatch {
    method: String,
    https: bool,
    host: Option<String>,
    path: String,
    port: Option<u16>,
    query: Option<String>,
    source: Option<SocketAddr>,
    destination_ip: Option<IpAddr>,
    sni: Option<String>,
    headers: Vec<(String, String)>,
    route: Arc<MatchedRoute>,
}

impl CachedMatch {
    fn new(input: &RouteRequest<'_>, route: Arc<MatchedRoute>) -> Self {
        Self {
            method: input.method.into(),
            https: input.scheme == "https",
            host: input.host.map(str::to_owned),
            path: input.path.into(),
            port: input.destination_port,
            query: input.raw_query.map(str::to_owned),
            source: input.source,
            destination_ip: input.destination_ip,
            sni: input.sni.map(str::to_owned),
            headers: input
                .headers
                .iter()
                .map(|&(key, val)| (key.into(), val.into()))
                .collect(),
            route,
        }
    }

    fn matches(&self, input: &RouteRequest<'_>) -> bool {
        self.path == input.path
            && self.host.as_deref() == input.host
            && self.method == input.method
            && self.https == (input.scheme == "https")
            && self.port == input.destination_port
            && self.query.as_deref() == input.raw_query
            && self.source == input.source
            && self.destination_ip == input.destination_ip
            && self.sni.as_deref() == input.sni
            && self
                .headers
                .iter()
                .map(|(key, val)| (key.as_str(), val.as_str()))
                .eq(input.headers.iter().copied())
    }
}

#[derive(Default)]
struct RouteCache {
    revision: Weak<Revision>,
    matches: VecDeque<CachedMatch>,
}

thread_local! {
    static ROUTE_CACHE: RefCell<RouteCache> = RefCell::default();
}

fn match_route(revision: &Arc<Revision>, request: &RouteRequest<'_>) -> Option<Arc<MatchedRoute>> {
    // Match results depend on the starting revision. A weak pointer keeps its
    // identity unique without holding an obsolete router and plugin state alive.
    // Requests share the immutable match, including its owned path and host.
    ROUTE_CACHE.with_borrow_mut(|cache| {
        if cache.revision.as_ptr() != Arc::as_ptr(revision) {
            cache.revision = Arc::downgrade(revision);
            cache.matches.clear();
        }
        if let Some(hit) = cache.matches.iter().find(|hit| hit.matches(request)) {
            return Some(hit.route.clone());
        }
        let route = Arc::new(revision.router.r#match(request).map(MatchedRoute::from)?);
        if cache.matches.len() == 4 {
            cache.matches.pop_back();
        }
        cache
            .matches
            .push_front(CachedMatch::new(request, route.clone()));
        Some(route)
    })
}

fn split_target(raw: &str) -> (&str, Option<&str>) {
    raw.split_once('?')
        .map_or((raw, None), |(path, query)| (path, Some(query)))
}

fn request_host(req: &RequestHeader) -> Option<&str> {
    req.headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .or_else(|| {
            (req.version == http::Version::HTTP_2)
                .then(|| req.uri.authority().map(http::uri::Authority::as_str))
                .flatten()
        })
}

fn grpc_content_type(req: &RequestHeader) -> bool {
    req.headers
        .get(header::CONTENT_TYPE)
        .is_some_and(|v| v.as_bytes().starts_with(b"application/grpc"))
}

fn is_grpc_request(req: &RequestHeader) -> bool {
    req.version == http::Version::HTTP_2 && grpc_content_type(req)
}

fn grpc_route_rejection(
    req: &RequestHeader,
    scheme: &str,
    tls_only: bool,
) -> Option<LocalResponse> {
    if !grpc_content_type(req) {
        Some(LocalResponse::error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Some("Non-gRPC request matched gRPC route"),
        ))
    } else if req.version != http::Version::HTTP_2 {
        Some(
            LocalResponse::error(
                StatusCode::UPGRADE_REQUIRED,
                Some("Please use HTTP2 protocol"),
            )
            .with_header(header::CONNECTION, HeaderValue::from_static("Upgrade"))
            .with_header(header::UPGRADE, HeaderValue::from_static("HTTP/2")),
        )
    } else if tls_only && scheme != "https" {
        Some(
            LocalResponse::new(StatusCode::OK)
                .with_header(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/grpc"),
                )
                .with_header(
                    http::HeaderName::from_static("grpc-status"),
                    HeaderValue::from_static("1"),
                )
                .with_header(
                    http::HeaderName::from_static("grpc-message"),
                    HeaderValue::from_static("gRPC request matched gRPCs route"),
                ),
        )
    } else {
        None
    }
}

fn request_scheme(session: &Session) -> &'static str {
    if session
        .digest()
        .is_some_and(|digest| digest.ssl_digest.is_some())
    {
        "https"
    } else {
        "http"
    }
}

fn request_sni(session: &Session) -> Option<&str> {
    Some(
        &session
            .digest()?
            .ssl_digest
            .as_ref()?
            .extension
            .get::<crate::tls::ServerName>()?
            .0,
    )
}

fn client_ip(session: &Session) -> IpAddr {
    session
        .client_addr()
        .and_then(|a| a.as_inet())
        .map_or(IpAddr::V4(Ipv4Addr::LOCALHOST), |a| a.ip())
}

pub(crate) fn tls_name(authority: &str) -> &str {
    if let Some((ip, _)) = authority
        .strip_prefix('[')
        .and_then(|host| host.split_once(']'))
    {
        ip
    } else if authority.parse::<IpAddr>().is_ok() {
        authority
    } else {
        authority
            .split_once(':')
            .map_or(authority, |(host, _)| host)
    }
}

// Pingora can also match a name with underscores replaced by dashes. Recheck
// these names against the already verified chain to require Kong's exact name.
fn verify_exact_tls_name(ssl: &SslRef, name: &str) -> Option<bool> {
    let chain = ssl.verified_chain()?;
    let leaf = chain.get(0)?;
    let root = chain.iter().last()?;
    let mut store = X509StoreBuilder::new().ok()?;
    store.add_cert(root.to_owned()).ok()?;
    let mut params = X509VerifyParam::new().ok()?;
    params.set_host(name).ok()?;
    store.set_param(&params).ok()?;
    X509StoreContext::new()
        .ok()?
        .init(&store.build(), leaf, chain, |ctx| ctx.verify_cert())
        .ok()
}

/// nginx `$host`: lowercased Host header without port.
fn kyorux_host(h: &str) -> Cow<'_, str> {
    let h = h.trim();
    let host = if let Some(rest) = h.strip_prefix('[') {
        rest.split_once(']').map_or(h, |(inner, _)| inner)
    } else {
        h.rsplit_once(':')
            .filter(|(_, port)| port.bytes().all(|b| b.is_ascii_digit()))
            .map_or(h, |(host, _)| host)
    };
    if host.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(host.to_ascii_lowercase())
    } else {
        Cow::Borrowed(host)
    }
}

/// Fuzzing entry points for request header and target handling. Each call runs
/// the same private functions the proxy uses on a client request.
#[cfg(fuzzing)]
pub mod fuzz {
    use super::*;
    use pingora_core::apps::{HttpServerApp, HttpServerOptions, ReusedHttpStream, ServerApp};
    use pingora_core::protocols::http::{ServerSession, v2::server::H2Options};
    use pingora_core::server::ShutdownWatch;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Runs a future on a runtime that is kept between inputs.
    fn block_on(future: impl Future<Output = ()>) {
        thread_local! {
            static RUNTIME: tokio::runtime::Runtime =
                tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        }
        RUNTIME.with(|runtime| runtime.block_on(future));
    }

    pub fn proxy_protocol(data: &[u8]) {
        block_on(async {
            let mut rest = data;
            if crate::proxy_protocol::read(&mut rest).await.is_err() {
                return;
            }
            // The bytes after the header belong to the client's request.
            let header = &data[..data.len() - rest.len()];
            if header.starts_with(b"PROXY ") {
                assert!(header.len() <= 107);
                assert_eq!(
                    header.windows(2).position(|w| w == b"\r\n"),
                    Some(header.len() - 2)
                );
            } else {
                let length = u16::from_be_bytes([header[14], header[15]]);
                assert_eq!(header.len(), 16 + usize::from(length));
            }
        });
    }

    struct Echo(crate::HttpLimits, HttpServerOptions);

    #[async_trait]
    impl HttpServerApp for Echo {
        async fn process_new_http(
            self: &Arc<Self>,
            mut session: ServerSession,
            _: &ShutdownWatch,
        ) -> Option<ReusedHttpStream> {
            if !self.0.accept_h2(&mut session) {
                return None;
            }
            while let Ok(Some(_)) = session.read_request_body().await {}
            let mut response = ResponseHeader::build(200, None).unwrap();
            response.insert_header(header::CONTENT_LENGTH, 0).unwrap();
            let _ = session.write_response_header(Box::new(response)).await;
            let _ = session.finish().await;
            None
        }

        fn h2_options(&self) -> Option<H2Options> {
            Some(self.0.h2_options())
        }

        fn server_options(&self) -> Option<&HttpServerOptions> {
            Some(&self.1)
        }
    }

    /// Serves one HTTP/2 connection that receives these bytes and then ends.
    pub fn http2(data: &[u8], cut: usize) {
        block_on(async {
            crate::h2_guard::check_split(data, cut);
            let limits = crate::HttpLimits::default();
            let app = Arc::new(Echo(limits, crate::http_options(true, limits)));
            let (_running, shutdown) = tokio::sync::watch::channel(false);
            let (client, stream) = tokio::io::duplex(1024);
            let (mut answers, mut requests) = tokio::io::split(client);
            let send = async {
                let _ = requests.write_all(data).await;
                // h2 drops requests that have not started when the client leaves.
                for _ in 0..32 {
                    tokio::task::yield_now().await;
                }
                let _ = requests.shutdown().await;
            };
            let deadline = tokio::time::Instant::now() + limits.header_deadline();
            let stream = crate::h2_guard::guard(Box::new(stream), deadline, limits);
            let mut received = Vec::new();
            let receive = answers.read_to_end(&mut received);
            let _ = tokio::join!(send, receive, app.process_new(stream, &shutdown));
        });
    }

    pub struct Input<'a> {
        pub target: &'a [u8],
        pub http2: bool,
        pub headers: &'a [(Vec<u8>, Vec<u8>)],
        pub peer: IpAddr,
        pub trusted: &'a [String],
        pub real_ip_header: Option<&'a str>,
        pub recursive: bool,
        pub scheme_https: bool,
        pub port: u16,
        pub prefix: Option<&'a str>,
    }

    pub fn request(input: &Input<'_>) {
        let Ok(mut req) = RequestHeader::build(Method::GET, input.target, None) else {
            return;
        };
        if input.http2 {
            req.set_version(http::Version::HTTP_2);
        }
        for (name, value) in input.headers {
            if let (Ok(name), Ok(value)) = (
                http::HeaderName::from_bytes(name),
                HeaderValue::from_bytes(value),
            ) {
                let _ = req.append_header(name, value);
            }
        }
        let _ = valid_ingress(&req);
        let host = request_host(&req).map(|host| {
            let _ = tls_name(host);
            kyorux_host(host).into_owned()
        });
        let _ = split_target(&String::from_utf8_lossy(input.target));
        strip_client_identity(&mut req);
        let real_ip = crate::RealIp {
            trusted: input
                .trusted
                .iter()
                .filter_map(|net| net.parse().ok())
                .collect(),
            header: input.real_ip_header.and_then(|name| name.parse().ok()),
            proxy_protocol: false,
            recursive: input.recursive,
        };
        let client = real_ip.client(input.peer, &req.headers);
        if strip_connection_nominations(&mut req).is_err() {
            return;
        }
        let mut sidecar = req.clone();
        let _ = forward_to_sidecar(
            &mut sidecar,
            client,
            input.port,
            if input.scheme_https { "https" } else { "http" },
        );
        let path = String::from_utf8_lossy(input.target);
        let path = split_target(&path).0;
        let headers = req.headers.clone();
        let mut upstream = req.clone();
        let _ = build_request(
            &mut upstream,
            Method::GET,
            input.target,
            &headers,
            None,
            &Forwarded {
                client_ip: client,
                peer_ip: input.peer,
                scheme: if input.scheme_https { "https" } else { "http" },
                host: host.as_deref().unwrap_or_default(),
                port: input.port,
                path,
                prefix: input.prefix,
                upstream_host: host.as_deref(),
                request_id: None,
                trusted_headers: None,
            },
        );
        let _ = escape(input.target);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kyorux_config::Config;
    use kyorux_pdk::{DefaultsProfile, SharedDicts};

    #[test]
    fn preserve_local_and_upstream_cookies_alongside_plugin_cookies() {
        let mut pending = http::HeaderMap::new();
        pending.append(header::SET_COOKIE, HeaderValue::from_static("login=abc"));
        pending.append(header::SET_COOKIE, HeaderValue::from_static("grant=def"));
        for proxied in [false, true] {
            let mut headers = LocalResponse::new(StatusCode::OK)
                .append_header(header::SET_COOKIE, HeaderValue::from_static("first=1"))
                .append_header(header::SET_COOKIE, HeaderValue::from_static("second=2"))
                .headers;
            merge_access_headers(&mut headers, &pending, proxied);
            assert_eq!(
                headers
                    .get_all(header::SET_COOKIE)
                    .iter()
                    .map(|v| v.to_str().unwrap())
                    .collect::<Vec<_>>(),
                ["first=1", "second=2", "login=abc", "grant=def"]
            );
        }
    }

    #[test]
    fn ingress_requires_one_valid_http11_authority_and_supported_framing() {
        let mut req = RequestHeader::build(Method::GET, b"/", None).unwrap();
        req.set_version(http::Version::HTTP_11);
        assert!(!valid_ingress(&req));
        for host in [
            "",
            "bad host",
            "bad/host",
            "user@example.test",
            "example.test:bad",
        ] {
            req.insert_header("Host", host).unwrap();
            assert!(!valid_ingress(&req), "{host}");
        }
        req.insert_header("Host", "[::1]:8000").unwrap();
        assert!(valid_ingress(&req));
        req.append_header("Host", "other.test").unwrap();
        assert!(!valid_ingress(&req));
        req.insert_header("Host", "example.test").unwrap();
        req.insert_header("Transfer-Encoding", "chunked").unwrap();
        assert!(valid_ingress(&req));
        req.insert_header("Content-Length", "1").unwrap();
        assert!(!valid_ingress(&req));
        req.remove_header("content-length");
        req.insert_header("Transfer-Encoding", "gzip, chunked")
            .unwrap();
        assert!(!valid_ingress(&req));
    }

    #[test]
    fn ingress_removes_connection_nominations_but_keeps_authority_and_framing() {
        for (framing, value) in [("Content-Length", "1"), ("Transfer-Encoding", "chunked")] {
            let mut req = RequestHeader::build(Method::POST, b"/", None).unwrap();
            req.insert_header("Host", "example.test").unwrap();
            req.insert_header(framing, value).unwrap();
            req.append_header("Connection", "close, X-Local, Content-Length")
                .unwrap();
            req.append_header("Connection", "\t vIa , Transfer-Encoding,")
                .unwrap();
            req.append_header("X-Local", "first").unwrap();
            req.append_header("X-Local", "second").unwrap();
            req.insert_header("Via", "1.1 edge").unwrap();
            req.insert_header("X-Kept", "value").unwrap();

            strip_connection_nominations(&mut req).unwrap();

            for name in ["connection", "x-local", "via"] {
                assert!(!req.headers.contains_key(name), "{name}");
            }
            assert_eq!(req.headers["host"], "example.test");
            assert_eq!(req.headers[framing], value);
            assert_eq!(req.headers["x-kept"], "value");
        }
    }

    #[test]
    fn ingress_rejects_malformed_or_protected_connection_nominations() {
        let mut req = RequestHeader::build(Method::GET, b"/", None).unwrap();
        for value in [
            "close, invalid name",
            "close, HOST",
            "close, X-Forwarded-For",
            "close, a, b, c, d, e, f, g, h, i",
        ] {
            req.insert_header("Connection", value).unwrap();
            assert!(strip_connection_nominations(&mut req).is_err(), "{value}");
        }
    }

    #[test]
    fn header_routes_do_not_reuse_a_match_for_different_values() {
        let config = Config::parse(
            r#"
_format_version: "3.0"
services:
  - name: backend
    url: http://backend
    routes:
      - name: scoped
        paths: [/direct]
        headers: {x-region: [east]}
"#,
        )
        .unwrap();
        let rev =
            Arc::new(Revision::build(&config, DefaultsProfile::Kyorux, Arc::default()).unwrap());
        for (region, matched) in [("east", true), ("west", false), ("east", true)] {
            assert_eq!(
                match_route(
                    &rev,
                    &RouteRequest {
                        method: "GET",
                        headers: &[("x-region", region)],
                        path: "/direct",
                        scheme: "http",
                        destination_port: Some(80),
                        ..RouteRequest::default()
                    }
                )
                .is_some(),
                matched
            );
        }
    }

    #[test]
    fn delegated_https_preserves_transport_and_removes_hop_headers() {
        let mut req = RequestHeader::build(Method::GET, b"/", None).unwrap();
        req.append_header("Connection", "X-Local").unwrap();
        req.append_header("X-Local", "ignored").unwrap();
        req.append_header("Keep-Alive", "timeout=5").unwrap();
        strip_connection_nominations(&mut req).unwrap();
        forward_to_sidecar(&mut req, Ipv4Addr::LOCALHOST.into(), 443, "https").unwrap();
        assert_eq!(req.headers["x-forwarded-proto"], "https");
        assert!(!req.headers.contains_key("x-local"));
        assert_eq!(req.headers["connection"], "close");
        assert!(!req.headers.contains_key("keep-alive"));
    }

    #[test]
    fn route_cache_uses_the_starting_revision_and_request_keys() {
        let revision = |backend| {
            let config = Config::parse(&format!(
                r#"
_format_version: "3.0"
services:
  - name: service
    url: http://{backend}:80
    routes:
      - name: direct
        paths: [/direct]
        methods: [GET]
"#
            ))
            .unwrap();
            Arc::new(
                Revision::build(
                    &config,
                    DefaultsProfile::Kyorux,
                    Arc::new(SharedDicts::new()),
                )
                .unwrap(),
            )
        };
        let request = RequestHeader::build(Method::GET, b"/direct", None).unwrap();
        let first = revision("first");
        let second = revision("second");
        let select = |revision: &Arc<Revision>, request: &RequestHeader, path: &str| {
            match_route(
                revision,
                &RouteRequest {
                    method: request.method.as_str(),
                    path,
                    scheme: "http",
                    destination_port: Some(80),
                    ..RouteRequest::default()
                },
            )
        };
        let retained = select(&first, &request, "/direct").unwrap();
        let cached = select(&first, &request, "/direct").unwrap();
        assert!(Arc::ptr_eq(&retained, &cached));
        for (revision, host) in [(&first, "first"), (&first, "first"), (&second, "second")] {
            let found = select(revision, &request, "/direct").unwrap();
            assert_eq!(found.upstream_host.as_deref(), Some(host));
        }
        assert_eq!(retained.upstream_host.as_deref(), Some("first"));
        let post = RequestHeader::build(Method::POST, b"/direct", None).unwrap();
        assert!(select(&second, &post, "/direct").is_none());
        assert!(select(&second, &request, "/other").is_none());
    }

    #[test]
    fn expression_route_cache_keeps_query_headers_and_socket_fields_distinct() {
        let config = Config::parse_with_flavor(
            r#"
_format_version: "3.0"
routes:
  - name: expression
    expression: >-
      http.path == "/test" && http.queries.flag == "" &&
      any(http.headers.x_mode) == "yes" && net.protocol == "https" &&
      tls.sni == "name.test" && net.src.ip == 192.0.2.1 &&
      net.src.port == 1000 && net.dst.ip == 192.0.2.2 && net.dst.port == 2000
  - name: fallback
    paths: [/test]
"#,
            kyorux_config::RouterFlavor::Expressions,
        )
        .unwrap();
        let revision =
            Arc::new(Revision::build(&config, DefaultsProfile::Kyorux, Arc::default()).unwrap());
        let direct = config.routes()[0].id;
        let fallback = config.routes()[1].id;
        let req = RouteRequest {
            method: "GET",
            scheme: "https",
            path: "/test",
            raw_query: Some("flag"),
            source: Some("192.0.2.1:1000".parse().unwrap()),
            destination_ip: Some("192.0.2.2".parse().unwrap()),
            destination_port: Some(2000),
            sni: Some("name.test"),
            headers: &[("x-mode", "no"), ("x-mode", "yes")],
            ..RouteRequest::default()
        };
        for changed in [
            RouteRequest {
                raw_query: Some("flag=true"),
                ..req
            },
            RouteRequest {
                raw_query: None,
                ..req
            },
            RouteRequest {
                headers: &[("x-mode", "no")],
                ..req
            },
            RouteRequest {
                scheme: "http",
                ..req
            },
            RouteRequest { sni: None, ..req },
            RouteRequest {
                source: Some("192.0.2.1:1001".parse().unwrap()),
                ..req
            },
            RouteRequest {
                source: Some("192.0.2.3:1000".parse().unwrap()),
                ..req
            },
            RouteRequest {
                destination_ip: Some("192.0.2.3".parse().unwrap()),
                ..req
            },
            RouteRequest {
                destination_port: Some(2001),
                ..req
            },
        ] {
            assert_eq!(match_route(&revision, &req).unwrap().route_id, direct);
            assert_eq!(match_route(&revision, &changed).unwrap().route_id, fallback);
            assert_eq!(match_route(&revision, &req).unwrap().route_id, direct);
        }
    }

    #[test]
    fn host_strips_port_and_lowercases() {
        assert_eq!(kyorux_host("Example.COM:8000"), "example.com");
        assert_eq!(kyorux_host("[::1]:80"), "::1");
        assert_eq!(kyorux_host("plain"), "plain");
    }
}
