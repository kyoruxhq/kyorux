mod acme;
pub(crate) mod arguments;
mod audit;
mod auth;
mod clustering;
mod config;
pub(crate) mod entities;
pub(crate) mod health;
mod node;
mod page;
pub(crate) mod proxy_cache;
mod redact;
mod schema;
mod snapshot;

pub use auth::AdminAuth;
pub(crate) use node::Node;
pub(crate) use snapshot::Snapshot;

use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use futures_util::future::Either;
use http::{Method, Response, StatusCode, Version, header};
use pingora_core::apps::{
    HttpPersistentSettings, HttpServerApp, ReusedHttpStream, http_app::ServeHttp,
};
use pingora_core::protocols::http::ServerSession;
use pingora_core::server::ShutdownWatch;
use pingora_http::ResponseHeader;
use serde_json::{Value, json};

use crate::node_log::{AccessLog, HttpRecord, ListenerLog};
use crate::process::MAX_DRAIN_TTL;
use crate::reload::{EMPTY_CONFIG_HASH, Reload, Update};

fn too_large() -> Response<Vec<u8>> {
    Response::builder()
        .status(StatusCode::PAYLOAD_TOO_LARGE)
        .header(header::CONTENT_TYPE, "text/html; charset=UTF-8")
        .header(header::CONTENT_LENGTH, crate::ingress::TOO_LARGE_HTML.len())
        .body(crate::ingress::TOO_LARGE_HTML.as_bytes().to_vec())
        .unwrap()
}
const BODY_TOO_LARGE: (StatusCode, &str) = (
    StatusCode::PAYLOAD_TOO_LARGE,
    "Configuration body is too large",
);
const BODY_READ_ERROR: (StatusCode, &str) =
    (StatusCode::BAD_REQUEST, "could not read configuration body");
const NOT_READY: &str = "no configuration available (configuration hash is not initialized)";

pub(crate) struct Admin(pub(crate) Arc<Reload>, pub(crate) Arc<Node>);
pub(crate) struct Status(pub(crate) Arc<Reload>);

fn local_peer(peer: std::net::IpAddr, local: Option<std::net::IpAddr>) -> bool {
    peer.to_canonical().is_loopback() || Some(peer) == local
}

impl Status {
    async fn database_ready(&self) -> bool {
        match self.0.readiness.get() {
            Some(probe) => probe.check().await,
            None => self.0.database_reachable() != Some(false),
        }
    }

    async fn change_readiness(&self, session: &mut ServerSession) -> Response<Vec<u8>> {
        let local = session
            .server_addr()
            .and_then(|a| a.as_inet())
            .map(|a| a.ip());
        if !session
            .client_addr()
            .and_then(|a| a.as_inet())
            .is_some_and(|a| local_peer(a.ip(), local))
        {
            return empty(StatusCode::FORBIDDEN);
        }
        let query = page::query(session.req_header().uri.query());
        let params = match schema_body(session, &query).await {
            Ok(body) => body,
            Err(response) => return response,
        };
        match params["status"].as_str() {
            Some("ready") => self.0.set_drain(0, true),
            Some("draining") => {
                let ttl = match params.get("ttl") {
                    None => Some(3600.0),
                    Some(Value::String(s)) => s.trim().parse().ok(),
                    Some(n) => n.as_f64(),
                };
                match ttl {
                    Some(n) if (0.0..=MAX_DRAIN_TTL as f64).contains(&n) && n.fract() == 0.0 => {
                        self.0.set_drain(n as u64, false);
                    }
                    _ => return message(StatusCode::BAD_REQUEST, "Invalid drain TTL"),
                }
            }
            _ => return empty(StatusCode::BAD_REQUEST),
        }
        empty(StatusCode::NO_CONTENT)
    }
}

/// The two control listeners share HTTP response handling and log their
/// actual sent bytes. Diagnostics use the listener's error destination.
pub(crate) struct Control<A>(
    pub(crate) A,
    pub(crate) AccessLog,
    pub(crate) ListenerLog,
    pub(crate) crate::HttpLimits,
    pub(crate) Arc<crate::AccessRules>,
    pub(crate) pingora_core::apps::HttpServerOptions,
);

#[async_trait]
impl<A: ServeHttp + Send + Sync> HttpServerApp for Control<A> {
    fn server_options(&self) -> Option<&pingora_core::apps::HttpServerOptions> {
        Some(&self.5)
    }

    fn h2_options(&self) -> Option<pingora_core::protocols::http::v2::server::H2Options> {
        Some(self.3.h2_options())
    }

    async fn process_new_http(
        self: &Arc<Self>,
        mut session: ServerSession,
        shutdown: &ShutdownWatch,
    ) -> Option<ReusedHttpStream> {
        let started = self.1.enabled().then(Instant::now);
        match session.read_request().await {
            Ok(true) => crate::ingress::read_progress(None),
            Ok(false) => return None,
            Err(error) => {
                self.io_error("reading request", &error);
                return None;
            }
        }
        if *shutdown.borrow() || !session.is_body_done() {
            session.set_keepalive(None);
        }
        session.set_read_timeout(Some(self.3.body_deadline()));
        if session.as_http2().is_some() && !self.3.accept_h2(&mut session) {
            return None;
        }
        session.req_header_mut().extensions_mut().insert(self.3);
        let declared = self.3.declared_too_large(&session);
        let denied = session
            .client_addr()
            .and_then(|a| a.as_inet())
            .is_some_and(|a| self.4.denies(a.ip()));
        let response = if declared && matches!(self.2, ListenerLog::Status) {
            session.set_keepalive(None);
            too_large()
        } else if denied && !declared {
            session.set_keepalive(None);
            Response::builder()
                .status(StatusCode::FORBIDDEN)
                .header(header::CONTENT_TYPE, "text/html; charset=UTF-8")
                .header(header::CONTENT_LENGTH, crate::ingress::FORBIDDEN_HTML.len())
                .body(crate::ingress::FORBIDDEN_HTML.as_bytes().to_vec())
                .unwrap()
        } else {
            self.0.response(&mut session).await
        };
        let (head, body) = response.into_parts();
        let status = head.status;
        let mut response_head: ResponseHeader = head.into();
        if status == StatusCode::PAYLOAD_TOO_LARGE {
            let _ = response_head.set_reason_phrase(Some("Request Entity Too Large"));
        }
        let sent = async {
            session
                .write_response_header(Box::new(response_head))
                .await?;
            if !body.is_empty() {
                session.write_response_body(body.into(), true).await?;
            }
            Ok::<_, Box<pingora_error::Error>>(())
        }
        .await;
        if let Err(error) = &sent {
            self.io_error("writing response", error);
        }
        if let Some(started) = started {
            let path = session.req_header().uri.path();
            let admin_route = (!denied
                && !declared
                && matches!(self.2, ListenerLog::Admin)
                && path != "/robots.txt")
                .then(|| audit::route(path));
            self.1.http(HttpRecord {
                session: &session,
                log_fields: None,
                client: session
                    .client_addr()
                    .and_then(|addr| addr.as_inet())
                    .map(|addr| addr.ip()),
                status,
                body_bytes: session.body_bytes_sent(),
                kong_id: None,
                admin_route,
                error_page: false,
                elapsed: started.elapsed(),
                upstream: None,
                upstream_status: None,
                upstream_elapsed: None,
                upstream_connect: None,
                upstream_header: None,
            });
        }
        if sent.is_err() {
            return None;
        }
        let settings = HttpPersistentSettings::for_session(&session);
        match session.finish().await {
            Ok(stream) => {
                stream.map(|stream| ReusedHttpStream::from_reusable_stream(stream, settings))
            }
            Err(error) => {
                self.io_error("finishing response", &error);
                None
            }
        }
    }
}

impl<A> Control<A> {
    fn io_error(&self, phase: &'static str, error: &pingora_error::Error) {
        let kind = error.etype();
        match self.2 {
            ListenerLog::Admin => {
                tracing::info!(target: "kyorux::node_log::admin", ?kind, "{phase}")
            }
            _ => tracing::info!(target: "kyorux::node_log::status", ?kind, "{phase}"),
        }
    }
}

#[async_trait]
impl ServeHttp for Admin {
    async fn response(&self, session: &mut ServerSession) -> Response<Vec<u8>> {
        let head = session.req_header().method == Method::HEAD;
        let started = std::time::Instant::now();
        let limits = session
            .req_header()
            .extensions
            .get::<crate::HttpLimits>()
            .copied()
            .unwrap_or_else(|| crate::Ingress::default().admin);
        let mut response = if limits.declared_too_large(session) {
            too_large()
        } else {
            self.authenticated(session).await
        };
        if self.1.headers.admin_latency {
            response.headers_mut().insert(
                "x-kong-admin-latency",
                (started.elapsed().as_millis() as u64).into(),
            );
        }
        if self.1.headers.server {
            response.headers_mut().insert(
                header::SERVER,
                http::HeaderValue::from_static(crate::proxy::SERVER_TOKENS),
            );
        }
        if head {
            response.body_mut().clear();
        }
        response
    }
}

impl Admin {
    async fn dispatch(&self, session: &mut ServerSession, read_only: bool) -> Response<Vec<u8>> {
        let (revision, folder) = self.0.revision_and_folder();
        let method = session.req_header().method.clone();
        let mut response = self
            .dispatch_with_revision(session, revision.as_deref(), &folder)
            .await;
        if read_only {
            redact::filter(
                &mut response,
                session.req_header().uri.path(),
                &method,
                &folder,
            );
        }
        response
    }

    async fn dispatch_with_revision(
        &self,
        session: &mut ServerSession,
        revision: Option<&crate::Revision>,
        folder: &kyorux_wasm::PluginSet,
    ) -> Response<Vec<u8>> {
        let req = session.req_header();
        let write = self.0.is_postgres()
            && matches!(
                req.method,
                Method::POST | Method::PATCH | Method::PUT | Method::DELETE
            );
        if let Some(response) = acme::route(&self.0, session).await {
            return response;
        }
        let req = session.req_header();
        if req.uri.path().trim_end_matches('/') == "/config" && req.method == Method::POST {
            if write {
                return message(
                    StatusCode::BAD_REQUEST,
                    "this endpoint is only available when Kong is configured to not use a database",
                );
            }
            return self.replace_config(session).await;
        }
        let raw_path = req.uri.path().trim_end_matches('/').to_owned();
        let path = if raw_path.is_empty() {
            "/"
        } else {
            raw_path.as_str()
        };
        let segments: Vec<_> = path.strip_prefix('/').unwrap_or(path).split('/').collect();
        let method = if req.method == Method::HEAD {
            Method::GET
        } else {
            req.method.clone()
        };
        if self.0.plugin_loaded(kyorux_plugins::proxy_cache::NAME)
            && let Some(response) = proxy_cache::route(self, revision, &method, &segments).await
        {
            return response;
        }
        let query = page::query(req.uri.query());

        if method == Method::GET {
            match segments.as_slice() {
                [""] => {
                    return json_response(StatusCode::OK, self.1.root(&self.0, revision, folder));
                }
                ["clustering", "data-planes" | "status"] => {
                    return clustering::get(&self.0, path, &query).await;
                }
                ["status"] => return node::status(&self.0, revision, &query),
                ["endpoints"] => {
                    return fixtures_response(include_str!("../admin-fixtures/endpoints.json"));
                }
                ["config"] if self.0.is_postgres() => {
                    return message(
                        StatusCode::BAD_REQUEST,
                        "this endpoint is only available when Kong is configured to not use a database",
                    );
                }
                ["config"] => {
                    let snapshot = Snapshot::default();
                    let active = revision.map_or(&snapshot, |rev| &rev.admin);
                    return json_response(StatusCode::OK, json!({"config": active.export()}));
                }
                ["tags"] | ["tags", _] => {
                    let snapshot = Snapshot::default();
                    let active = revision.map_or(&snapshot, |rev| &rev.admin);
                    let tag = segments.get(1).map(|name| entities::decode(name));
                    let result = if self.0.is_postgres() {
                        page::postgres_tags(active, tag.as_deref(), path, &query)
                    } else {
                        page::tag_index(active, tag.as_deref(), path, &query)
                    };
                    return match result {
                        Ok(body) => json_response(StatusCode::OK, body),
                        Err(error) => error.response(),
                    };
                }
                ["metrics"] if self.0.plugin_loaded("prometheus") => {
                    return metrics_response(&self.0, revision);
                }
                ["plugins", "enabled"] => {
                    return json_response(
                        StatusCode::OK,
                        json!({
                            "enabled_plugins": Node::plugins(&self.0, folder),
                        }),
                    );
                }
                ["schemas", name] => {
                    let name = entities::decode(name);
                    if name == "keyauth_credentials"
                        && let Some(policy) = &self.0.settings.key_auth_encryption
                    {
                        let mut schema = schema::entity_schema(&name).unwrap().clone();
                        schema.as_object_mut().unwrap().remove("endpoint_key");
                        if let Some(key) = schema["fields"].as_array_mut().and_then(|fields| {
                            fields.iter_mut().find_map(|field| field.get_mut("key"))
                        }) {
                            key["required"] = json!(policy.hash_mode());
                            key["auto"] = json!(!policy.hash_mode());
                        }
                        return json_response(StatusCode::OK, schema);
                    }
                    return schema_response(
                        schema::visible_entity_schema(&name, self.0.router_flavor()),
                        "entity",
                        &name,
                    );
                }
                ["schemas", "plugins", name] | ["plugins", "schema", name] => {
                    let name = entities::decode(name);
                    let schema = schema::node_plugin_schema(&self.0, &name, folder)
                        .filter(|_| folder.contains(&name) || self.0.plugin_loaded(&name));
                    if segments[0] == "schemas"
                        && folder.contains(&name)
                        && let Some(schema) = schema
                    {
                        return json_response(
                            StatusCode::OK,
                            schema::folder_schema_with_protocols(schema),
                        );
                    }
                    let schema = if segments[0] == "plugins" {
                        schema.and_then(|schema| snapshot::field(schema, "config"))
                    } else {
                        schema
                    };
                    return schema_response(schema, "plugin", &name);
                }
                ["schemas", "vaults", name] => {
                    let name = entities::decode(name);
                    return schema_response(schema::vault_schema(&name), "vault", &name);
                }
                _ => {}
            }
        }
        if self.0.is_postgres()
            && (matches!(segments.as_slice(), ["tags"] | ["tags", _])
                || matches!(segments.as_slice(), ["cache"] | ["cache", _])
                    && method != Method::DELETE)
        {
            return if matches!(segments.as_slice(), ["cache", _]) && method == Method::GET {
                not_found()
            } else {
                entities::method_error()
            };
        }
        if let ["schemas", name, "validate"] = segments.as_slice() {
            if method == Method::POST {
                let name = entities::decode(name);
                if schema::entity_schema(&name).is_none() {
                    return schema_response(None, "entity", &name);
                }
                let body = match schema_body(session, &query).await {
                    Ok(body) => body,
                    Err(error) => return error,
                };
                return match schema::validate_with_revision(&self.0, folder, revision, &name, &body)
                {
                    Ok(()) => message(StatusCode::OK, "schema validation successful"),
                    Err(errors) => schema_violation(errors),
                };
            }
            if method != Method::GET || !matches!(*name, "plugins" | "vaults") {
                return entities::method_error();
            }
        }
        if matches!(
            path,
            "/" | "/status"
                | "/endpoints"
                | "/config"
                | "/clustering/status"
                | "/clustering/data-planes"
        ) || path == "/metrics" && self.0.plugin_loaded("prometheus")
        {
            return entities::method_error();
        }
        let health = matches!(
            segments.as_slice(),
            ["upstreams", _, "targets", _, "healthy" | "unhealthy"]
                | ["upstreams", _, "targets", _, _, "healthy" | "unhealthy"]
        );
        if write && !health {
            let body = if method == Method::DELETE {
                arguments::Arguments::default()
            } else {
                match arguments::read(session).await {
                    Ok(body) => body,
                    Err(error) => return error,
                }
            };
            return crate::postgres::Write::submit(&self.0, method, path, body).await;
        }
        let body = if matches!(method, Method::POST | Method::PATCH | Method::PUT)
            && !matches!(segments.last(), Some(&("healthy" | "unhealthy")))
        {
            match schema_body(session, &query).await {
                Ok(body) => body,
                Err(error) => return error,
            }
        } else {
            json!({})
        };
        entities::respond(
            &self.0,
            revision,
            entities::Request {
                method: &method,
                path,
                segments: &segments,
                query: &query,
                body,
            },
        )
        .await
    }

    async fn replace_config(&self, session: &mut ServerSession) -> Response<Vec<u8>> {
        if self.0.is_data_plane() {
            return method_not_allowed("GET");
        }
        let req = session.req_header();
        let query = page::query(req.uri.query());
        if req.headers.get_all(header::CONTENT_TYPE).iter().count() > 1 {
            return message(
                StatusCode::BAD_REQUEST,
                "Multiple Content-Type headers not allowed",
            );
        }
        let content_type = req
            .headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        let multipart = config::is_multipart(&content_type);
        if !multipart && content_type.to_ascii_lowercase().starts_with("multipart/") {
            return arguments::unsupported_media_type();
        }
        if multipart
            && req.version == Version::HTTP_2
            && config::multipart_boundary(&content_type).is_some()
        {
            // Kong's multipart parser opens an OpenResty request socket.
            return message(
                StatusCode::INTERNAL_SERVER_ERROR,
                "An unexpected error occurred",
            );
        }
        let body = match tokio::time::timeout(Duration::from_secs(30), read_body(session)).await {
            Ok(Ok(body)) => body,
            Ok(Err(BODY_TOO_LARGE)) => return too_large(),
            Ok(Err((status, error))) => return message(status, error),
            Err(_) => {
                return message(
                    StatusCode::REQUEST_TIMEOUT,
                    "Timed out while reading configuration",
                );
            }
        };
        let limits = session
            .req_header()
            .extensions
            .get::<crate::HttpLimits>()
            .copied()
            .unwrap_or_else(|| crate::Ingress::default().admin);
        if !multipart
            && body.len() > limits.buffer
            && !content_type.starts_with("application/x-www-form-urlencoded")
        {
            return message(
                StatusCode::BAD_REQUEST,
                "expected a declarative configuration",
            );
        }
        let payload = if multipart {
            Either::Left(config::ConfigRequest::parse_multipart(body, &content_type, query).await)
        } else {
            Either::Right((body, content_type, query))
        };
        let reload = self.0.clone();
        let response = tokio::task::spawn_blocking(move || {
            let request = match payload {
                Either::Left(request) => request,
                Either::Right((body, content_type, query)) => {
                    config::ConfigRequest::parse(body, &content_type, query)
                }
            };
            let request = match request {
                Ok(request) => request,
                Err(response) => return response,
            };
            match reload.try_replace(request.document, request.check_hash, request.parsed_json) {
                Ok(Update::Activated(revision)) => {
                    json_response(StatusCode::CREATED, revision.admin.import_result())
                }
                Ok(Update::Unchanged) => Response::builder()
                    .status(StatusCode::NOT_MODIFIED)
                    .body(Vec::new())
                    .unwrap(),
                Err(crate::reload::RejectedConfig {
                    document,
                    errors,
                    folder,
                }) => {
                    if multipart
                        && !request.parsed_json
                        && let [error] = errors.as_slice()
                        && error.path == "$"
                        && error.message == "expected an object"
                    {
                        return config::unserialize_error(&error.message);
                    }
                    config::rejected(
                        &errors,
                        request.flatten_errors.then_some(&document),
                        &folder,
                    )
                }
                Ok(Update::Busy) => {
                    let mut response = message(
                        StatusCode::TOO_MANY_REQUESTS,
                        "Currently loading previous configuration",
                    );
                    response.headers_mut().insert(header::RETRY_AFTER, 1.into());
                    response
                }
            }
        })
        .await;
        match response {
            Ok(response) => response,
            Err(error) => {
                tracing::error!(target: "kyorux::node_log::admin", %error, "configuration reload failed");
                message(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "An unexpected error occurred",
                )
            }
        }
    }
}

#[async_trait]
impl ServeHttp for Status {
    async fn response(&self, session: &mut ServerSession) -> Response<Vec<u8>> {
        let req = session.req_header();
        match req.uri.path() {
            "/status/ready" if req.method == Method::POST => {
                return self.change_readiness(session).await;
            }
            "/status/ready" if req.method != Method::GET => method_not_allowed("GET, POST"),
            "/status" | "/metrics" | "/metrics/" if req.method != Method::GET => {
                method_not_allowed("GET")
            }
            "/status" => {
                let revision = self.0.active.load();
                node::status(&self.0, revision.as_deref(), &page::query(req.uri.query()))
            }
            "/status/ready" if self.0.is_draining() => {
                message(StatusCode::SERVICE_UNAVAILABLE, "draining")
            }
            "/status/ready" if !self.database_ready().await => message(
                StatusCode::SERVICE_UNAVAILABLE,
                "failed to connect to database",
            ),
            "/status/ready" => match self.0.active.load().as_ref() {
                Some(revision) if revision.hash == EMPTY_CONFIG_HASH && !self.0.is_data_plane() => {
                    message(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "no configuration available (empty configuration present)",
                    )
                }
                Some(_) => message(StatusCode::OK, "ready"),
                None => message(StatusCode::SERVICE_UNAVAILABLE, NOT_READY),
            },
            "/metrics" | "/metrics/" => {
                let revision = self.0.active.load();
                metrics_response(&self.0, revision.as_deref())
            }
            _ => message(StatusCode::NOT_FOUND, "Not found"),
        }
    }
}

fn metrics_response(reload: &Reload, revision: Option<&crate::Revision>) -> Response<Vec<u8>> {
    let enabled = revision.is_some_and(|rev| rev.prometheus_enabled);
    let mut body = reload.metrics.render(enabled);
    reload.logs.render_dropped(&mut body);
    let body = body.into_bytes();
    Response::builder()
        .header(header::CONTENT_TYPE, "text/plain; charset=UTF-8")
        .header(header::CONTENT_LENGTH, body.len())
        .body(body)
        .unwrap()
}

fn schema_response(schema: Option<&Value>, kind: &str, name: &str) -> Response<Vec<u8>> {
    match schema {
        Some(schema) => json_response(StatusCode::OK, schema.clone()),
        None => message(StatusCode::NOT_FOUND, &format!("No {kind} named '{name}'")),
    }
}

fn fixtures_response(json: &str) -> Response<Vec<u8>> {
    Response::builder()
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .header(header::CONTENT_LENGTH, json.len())
        .body(json.as_bytes().to_vec())
        .unwrap()
}

pub(crate) fn empty(status: StatusCode) -> Response<Vec<u8>> {
    Response::builder().status(status).body(Vec::new()).unwrap()
}

fn html_not_found() -> Response<Vec<u8>> {
    const NOT_FOUND: &str = "<html>\r\n<head><title>404 Not Found</title></head>\r\n\
                        <body>\r\n<center><h1>404 Not Found</h1></center>\r\n</body>\r\n</html>\r\n";

    Response::builder()
        .status(StatusCode::NOT_FOUND)
        .header(header::CONTENT_TYPE, "text/html; charset=UTF-8")
        .header(header::CONTENT_LENGTH, NOT_FOUND.len())
        .body(NOT_FOUND.as_bytes().to_vec())
        .unwrap()
}

fn not_found() -> Response<Vec<u8>> {
    message(StatusCode::NOT_FOUND, "Not found")
}

pub(crate) fn schema_violation(fields: serde_json::Map<String, Value>) -> Response<Vec<u8>> {
    let mut violations = Vec::new();
    for (field, error) in &fields {
        if field == "@entity" {
            violations.extend(
                error
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .map(str::to_owned),
            );
        } else if let Some(errors) = error.as_object() {
            violations.extend(errors.iter().map(|(key, value)| {
                let value = value
                    .as_str()
                    .map_or_else(|| pretty_lua(value, 0), str::to_owned);
                format!("{field}.{key}: {value}")
            }));
        } else if let Some(errors) = error.as_array() {
            violations.extend(
                errors
                    .iter()
                    .enumerate()
                    .filter(|(_, value)| !value.is_null())
                    .map(|(index, value)| {
                        let value = value
                            .as_str()
                            .map_or_else(|| pretty_lua(value, 0), str::to_owned);
                        format!("{field}.{}: {value}", index + 1)
                    }),
            );
        } else if let Some(error) = error.as_str() {
            violations.push(format!("{field}: {error}"));
        }
    }
    let count = violations.len();
    let description = violations.join("; ");
    let message = if count == 1 {
        format!("schema violation ({description})")
    } else {
        format!("{count} schema violations ({description})")
    };
    json_response(
        StatusCode::BAD_REQUEST,
        json!({
            "fields": fields, "code": 2, "name": "schema violation", "message": message,
        }),
    )
}

fn pretty_lua(value: &Value, depth: usize) -> String {
    let entries = match value {
        Value::Object(fields) => fields
            .iter()
            .map(|(name, value)| {
                let key = if name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                {
                    name.clone()
                } else {
                    format!("[{}]", json!(name))
                };
                format!("{key} = {}", pretty_lua(value, depth + 1))
            })
            .collect::<Vec<_>>(),
        Value::Array(items) => {
            let mut array_part = true;
            items
                .iter()
                .enumerate()
                .filter_map(|(index, item)| {
                    if item.is_null() {
                        array_part = false;
                        None
                    } else if array_part {
                        Some(pretty_lua(item, depth + 1))
                    } else {
                        Some(format!("[{}] = {}", index + 1, pretty_lua(item, depth + 1)))
                    }
                })
                .collect()
        }
        _ => return value.to_string(),
    };
    if entries.is_empty() {
        return "{}".into();
    }
    let indent = "  ".repeat(depth + 1);
    let joined = entries.join(&format!(
        ",
{indent}"
    ));
    format!(
        "{{
{indent}{joined}
{}}}",
        "  ".repeat(depth)
    )
}

async fn schema_body(
    session: &mut ServerSession,
    query: &page::Query,
) -> Result<Value, Response<Vec<u8>>> {
    let content_type = session
        .get_header(header::CONTENT_TYPE)
        .and_then(|mime| mime.to_str().ok())
        .unwrap_or_default()
        .split(';')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let data = match tokio::time::timeout(Duration::from_secs(30), read_body(session)).await {
        Ok(Ok(data)) => data,
        Ok(Err(BODY_TOO_LARGE)) => return Err(too_large()),
        Ok(Err((status, error))) => return Err(message(status, error)),
        Err(_) => {
            return Err(message(
                StatusCode::REQUEST_TIMEOUT,
                "Timed out while reading request",
            ));
        }
    };
    let mut body = if content_type == "application/json" {
        serde_json::from_slice::<Value>(&data)
            .ok()
            .filter(Value::is_object)
            .ok_or_else(|| message(StatusCode::BAD_REQUEST, "Cannot parse JSON body"))?
    } else if content_type == "application/x-www-form-urlencoded" {
        Value::Object(
            form_urlencoded::parse(&data)
                .map(|(name, value)| (name.into_owned(), scalar_form_value(&value)))
                .collect(),
        )
    } else {
        json!({})
    };
    for (name, value) in query {
        body.as_object_mut()
            .unwrap()
            .entry(name)
            .or_insert_with(|| scalar_form_value(value));
    }
    Ok(body)
}

fn scalar_form_value(value: &str) -> Value {
    match value {
        "true" => json!(true),
        "false" => json!(false),
        _ => serde_json::from_str::<Value>(value)
            .ok()
            .filter(Value::is_number)
            .unwrap_or_else(|| json!(value)),
    }
}

async fn read_body(session: &mut ServerSession) -> Result<Vec<u8>, (StatusCode, &'static str)> {
    let limits = session
        .req_header()
        .extensions
        .get::<crate::HttpLimits>()
        .copied()
        .unwrap_or_else(|| crate::Ingress::default().admin);
    if limits.declared_too_large(session) {
        return Err(BODY_TOO_LARGE);
    }
    if session
        .get_header_bytes(header::EXPECT)
        .eq_ignore_ascii_case(b"100-continue")
    {
        let response = pingora_http::ResponseHeader::build(StatusCode::CONTINUE, None).unwrap();
        session
            .write_response_header(Box::new(response))
            .await
            .map_err(|_| BODY_READ_ERROR)?;
    }
    let mut body = Vec::new();
    loop {
        let chunk = tokio::time::timeout(limits.body_deadline(), session.read_request_body())
            .await
            .map_err(|_| {
                (
                    StatusCode::REQUEST_TIMEOUT,
                    "Timed out while reading request body",
                )
            })?;
        match chunk {
            Ok(Some(chunk)) if chunk.len() <= limits.body - body.len() => {
                body.extend_from_slice(&chunk);
            }
            Ok(Some(_)) => return Err(BODY_TOO_LARGE),
            Ok(None) => return Ok(body),
            Err(_) => return Err(BODY_READ_ERROR),
        }
    }
}

fn method_not_allowed(allow: &'static str) -> Response<Vec<u8>> {
    let mut response = message(StatusCode::METHOD_NOT_ALLOWED, "Method not allowed");
    response
        .headers_mut()
        .insert(header::ALLOW, http::HeaderValue::from_static(allow));
    response
}

fn message(status: StatusCode, message: &str) -> Response<Vec<u8>> {
    json_response(status, json!({"message": message}))
}

fn json_response(status: StatusCode, value: Value) -> Response<Vec<u8>> {
    let body = value.to_string().into_bytes();
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .header(header::CONTENT_LENGTH, body.len())
        .body(body)
        .unwrap()
}
