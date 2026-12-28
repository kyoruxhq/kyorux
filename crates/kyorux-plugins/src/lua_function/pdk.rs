use std::collections::BTreeMap;
use std::future::Future;
use std::net::IpAddr;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Version, header};
use kyorux_pdk::{HttpCtx, LocalResponse, LogContext, LuaSettings, ResponseSource};
use mlua::{Error, Function, IntoLua, Lua, LuaSerdeExt, MultiValue, Result, Table, Value};
use serde_json::Value as Json;

use super::{Phase, vm};

/// Transport details that are only populated for serverless handlers.
#[derive(Clone)]
pub struct Request {
    pub id: String,
    pub port: u16,
    pub client_port: u16,
    pub forwarded_client_port: u16,
    pub listener_port: u16,
    pub version: Version,
    pub started_at: Duration,
    pub sni: Option<String>,
    pub forwarded_prefix: Option<String>,
    pub peer_ip: IpAddr,
    pub trust: std::sync::Arc<dyn IpTrust>,
}

pub trait IpTrust: Send + Sync {
    fn is_trusted(&self, ip: IpAddr) -> bool;
}

#[derive(Clone, Default)]
struct ContextValues {
    shared: Json,
    plugins: BTreeMap<u64, Json>,
    ngx: Json,
}

pub(super) struct Invocation<'a> {
    pub phase: Phase,
    pub log: Option<&'a LogContext<'a>>,
    pub eof: bool,
    ctx: Option<&'a mut HttpCtx>,
    connection: Option<&'a mut http::Extensions>,
    sni: Option<&'a str>,
    status: Option<StatusCode>,
    output: BytesMut,
    response: Option<LocalResponse>,
    tables: [Option<Table>; 3],
    pub program: u64,
}

impl<'a> Invocation<'a> {
    pub fn http(phase: Phase, ctx: &'a mut HttpCtx) -> Self {
        Self {
            phase,
            ctx: Some(ctx),
            ..Self::new()
        }
    }

    pub fn certificate(sni: Option<&'a str>, shared: &'a mut http::Extensions) -> Self {
        Self {
            sni,
            connection: Some(shared),
            ..Self::new()
        }
    }

    fn new() -> Self {
        Self {
            phase: Phase::Certificate,
            log: None,
            eof: false,
            ctx: None,
            connection: None,
            sni: None,
            status: None,
            output: BytesMut::new(),
            response: None,
            tables: [None, None, None],
            program: 0,
        }
    }

    pub fn exited(&self) -> bool {
        self.response.is_some()
    }

    pub fn finish(&mut self) -> Option<LocalResponse> {
        self.response.take().or_else(|| {
            (!self.output.is_empty()).then(|| {
                LocalResponse::new(self.status.unwrap_or(StatusCode::OK))
                    .with_header(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"))
                    .with_body(self.output.split().freeze())
            })
        })
    }

    fn ctx(&mut self) -> Result<&mut HttpCtx> {
        self.ctx
            .as_deref_mut()
            .ok_or_else(|| Error::runtime("HTTP request unavailable in certificate phase"))
    }

    fn request_phase(&self) -> Result<()> {
        self.check(
            self.phase != Phase::Certificate,
            "rewrite, access, header_filter, body_filter, log",
        )
    }

    fn before_upstream(&self) -> Result<()> {
        self.check(
            matches!(self.phase, Phase::Rewrite | Phase::Access),
            "rewrite, access",
        )
    }

    fn read_response(&self) -> Result<()> {
        self.check(
            matches!(
                self.phase,
                Phase::HeaderFilter | Phase::BodyFilter | Phase::Log
            ),
            "header_filter, body_filter, log",
        )
    }

    fn write_response(&self) -> Result<()> {
        self.check(
            matches!(
                self.phase,
                Phase::Rewrite | Phase::Access | Phase::HeaderFilter
            ),
            "rewrite, access, header_filter",
        )
    }

    fn check(&self, allowed: bool, phases: &str) -> Result<()> {
        if allowed {
            Ok(())
        } else {
            Err(Error::runtime(format!(
                "function cannot be called in {} phase (only in: {phases})",
                self.phase.name()
            )))
        }
    }

    fn context(&mut self, lua: &Lua, index: usize) -> Result<Value> {
        if self.tables[index].is_none() {
            let saved = self
                .ctx
                .as_ref()
                .map(|ctx| &ctx.shared)
                .or(self.connection.as_deref())
                .and_then(http::Extensions::get::<ContextValues>);
            let value = match index {
                0 => saved.map(|v| &v.shared),
                1 => saved.and_then(|v| v.plugins.get(&self.program)),
                _ => saved.map(|v| &v.ngx),
            };
            let value = context_table(lua, value)?;
            let Value::Table(table) = value else {
                return Err(Error::runtime("invalid Lua context table"));
            };
            self.tables[index] = Some(table);
        }
        Ok(Value::Table(
            self.tables[index].clone().expect("context initialized"),
        ))
    }

    pub fn save(&mut self, lua: &Lua) -> Result<()> {
        if self.tables.iter().all(Option::is_none) {
            return Ok(());
        }
        let [shared, plugin, ngx] = self.tables.each_mut().map(Option::take);
        let serialize = |value: Option<Table>| {
            value
                .map(|table| encode_value(lua, Value::Table(table)))
                .transpose()
        };
        let (shared, plugin, ngx) = (serialize(shared)?, serialize(plugin)?, serialize(ngx)?);
        let program = self.program;
        let extensions = self
            .ctx
            .as_mut()
            .map(|ctx| &mut ctx.shared)
            .or(self.connection.as_deref_mut())
            .expect("Lua context is present");
        if extensions.get::<ContextValues>().is_none() {
            extensions.insert(ContextValues::default());
        }
        let saved = extensions
            .get_mut::<ContextValues>()
            .expect("context inserted");
        if let Some(value) = shared {
            saved.shared = value;
        }
        if let Some(value) = plugin {
            saved.plugins.insert(program, value);
        }
        if let Some(value) = ngx {
            saved.ngx = value;
        }
        Ok(())
    }

    pub fn dispatch(
        &mut self,
        lua: &Lua,
        operation: &str,
        mut args: MultiValue,
    ) -> Result<MultiValue> {
        let value = match operation {
            "ngx.get_phase" => if self.phase == Phase::Certificate {
                "ssl_cert"
            } else {
                self.phase.name()
            }
            .into_lua(lua)?,
            "ctx.shared" => self.context(lua, 0)?,
            "ctx.plugin" => self.context(lua, 1)?,
            "ngx.ctx" => self.context(lua, 2)?,
            "ngx.var.get" => {
                let key: String = next(lua, &mut args)?;
                self.variable(lua, &key)?
            }
            "ngx.var.set" => {
                let (key, value): (String, Option<String>) =
                    (next(lua, &mut args)?, next(lua, &mut args)?);
                if key != "args" {
                    return Err(Error::runtime(format!("ngx.var.{key} is read-only")));
                }
                self.before_upstream()?;
                self.ctx()?.upstream.raw_query = value;
                Value::Nil
            }
            "ngx.status.get" => {
                let status = self
                    .status
                    .or_else(|| self.ctx.as_ref()?.response.status)
                    .unwrap_or(StatusCode::OK);
                status.as_u16().into_lua(lua)?
            }
            "ngx.status.set" => {
                self.write_response()?;
                let status = status(lua, &mut args)?;
                if self.phase == Phase::HeaderFilter {
                    self.ctx()?.response.status = Some(status);
                }
                self.status = Some(status);
                Value::Nil
            }
            "ngx.header.get" => {
                let name = next(lua, &mut args)?;
                read_header(lua, &self.ctx()?.response.headers, name)?
            }
            "ngx.req.read_body" => {
                self.before_upstream()?;
                Value::Nil
            }
            "ngx.req.get_body_data" | "request.get_raw_body" => {
                self.before_upstream()?;
                let max: Option<i64> = next(lua, &mut args)?;
                let ctx = self.ctx()?;
                let empty = Bytes::new();
                let body = if ctx.upstream.buffered_body().is_none() {
                    Ok(&empty)
                } else {
                    ctx.get_raw_body(max)
                };
                return match body {
                    Ok(body) if body.is_empty() && operation.starts_with("ngx.") => {
                        Ok(MultiValue::new())
                    }
                    Ok(body) => many([Value::String(lua.create_string(body)?)]),
                    Err(_) if operation.starts_with("ngx.") => Ok(MultiValue::new()),
                    Err(error) => many([Value::Nil, error.to_string().into_lua(lua)?]),
                };
            }
            "request.get_body" | "ngx.req.get_post_args" => {
                self.before_upstream()?;
                let (kind, max, file) = if operation.starts_with("ngx.") {
                    (
                        Some("application/x-www-form-urlencoded".to_string()),
                        next(lua, &mut args)?,
                        None,
                    )
                } else {
                    (
                        next(lua, &mut args)?,
                        next(lua, &mut args)?,
                        next(lua, &mut args)?,
                    )
                };
                let ctx = self.ctx()?;
                if ctx.upstream.buffered_body().is_none() {
                    ctx.upstream.load_body(Bytes::new());
                }
                let future = ctx.get_body(kind.as_deref(), max, file);
                return match std::pin::pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
                    Poll::Ready(Ok((value, mime))) => {
                        many([lua.to_value(&value)?, Value::Nil, mime.into_lua(lua)?])
                    }
                    Poll::Ready(Err(error)) => many([Value::Nil, error.to_string().into_lua(lua)?]),
                    Poll::Pending => Err(Error::runtime(
                        "request body parsing requires asynchronous I/O",
                    )),
                };
            }
            "ngx.say" | "ngx.print" => {
                self.before_upstream()?;
                let text = text(lua, args)?;
                if self.output.len().saturating_add(text.len()) >= MAX_COPY {
                    return Err(Error::runtime("Lua response body too large"));
                }
                self.output.extend_from_slice(&text);
                if operation == "ngx.say" {
                    self.output.extend_from_slice(b"\n");
                }
                Value::Boolean(true)
            }
            "ngx.exit" | "response.exit" | "response.error" => {
                self.exit(lua, operation, &mut args)?;
                Value::Nil
            }
            "ngx.arg.get" | "ngx.arg.set" => self.body_argument(lua, operation, &mut args)?,
            "ip.is_trusted" => {
                let ip: String = next(lua, &mut args)?;
                let ip = ip.parse::<IpAddr>().map_err(Error::external)?;
                self.ctx()?
                    .shared
                    .get::<Request>()
                    .is_some_and(|request| request.trust.is_trusted(ip))
                    .into_lua(lua)?
            }
            "cache.read" => return self.cache_read(lua, &mut args),
            "cache.write" => self.cache_write(lua, &mut args)?,
            "ngx.log" => {
                let level: i32 = next(lua, &mut args)?;
                log(
                    lua,
                    self.ctx.as_deref(),
                    &format!("{level}"),
                    &text(lua, args)?,
                );
                Value::Nil
            }
            operation if operation.starts_with("log.") => {
                let level = operation.trim_start_matches("log.");
                match level {
                    "serialize" => {
                        let log = self.log.ok_or_else(|| {
                            Error::runtime("kong.log.serialize requires log phase")
                        })?;
                        let serialized = log.serialize(self.ctx()?);
                        lua.to_value(&serialized)?
                    }
                    "set_serialize_value" => {
                        self.request_phase()?;
                        let key: String = next(lua, &mut args)?;
                        let value = encode_value(lua, args.pop_front().unwrap_or(Value::Nil))?;
                        let ctx = self.ctx()?;
                        if ctx.shared.get::<kyorux_pdk::LogFields>().is_none() {
                            ctx.shared.insert(kyorux_pdk::LogFields::default());
                        }
                        ctx.shared
                            .get_mut::<kyorux_pdk::LogFields>()
                            .expect("log fields inserted")
                            .fields
                            .insert(key, value);
                        Value::Nil
                    }
                    _ => {
                        log(lua, self.ctx.as_deref(), level, &text(lua, args)?);
                        Value::Nil
                    }
                }
            }
            operation if operation.starts_with("request.") => {
                self.request(lua, &operation[8..], &mut args)?
            }
            operation if operation.starts_with("upstream.") => {
                self.upstream(lua, &operation[9..], &mut args)?
            }
            operation if operation.starts_with("response.") => {
                self.response(lua, &operation[9..], &mut args)?
            }
            operation if operation.starts_with("service_response.") => {
                self.service_response(lua, &operation[17..], &mut args)?
            }
            operation if operation.starts_with("client.") => {
                self.client(lua, &operation[7..], &mut args)?
            }
            _ => {
                return Err(Error::runtime(format!(
                    "unsupported Lua PDK operation '{operation}'"
                )));
            }
        };
        many([value])
    }

    fn request(&mut self, lua: &Lua, method: &str, args: &mut MultiValue) -> Result<Value> {
        self.request_phase()?;
        let ctx = self.ctx()?;
        let req = &ctx.request;
        let metadata = ctx.shared.get::<Request>();
        let up = &ctx.upstream;
        match method {
            "get_scheme" => req.scheme.as_str().into_lua(lua),
            "get_host" => req.host.as_str().into_lua(lua),
            "get_port" => metadata.map(|r| r.listener_port).into_lua(lua),
            "get_forwarded_scheme" => forwarded(ctx, "x-forwarded-proto")
                .unwrap_or(&req.scheme)
                .to_ascii_lowercase()
                .into_lua(lua),
            "get_forwarded_host" => forwarded(ctx, "x-forwarded-host")
                .map(|authority| {
                    without_userinfo(authority)
                        .split(':')
                        .next()
                        .unwrap_or_default()
                })
                .unwrap_or(&req.host)
                .to_ascii_lowercase()
                .into_lua(lua),
            "get_forwarded_port" => forwarded(ctx, "x-forwarded-port")
                .and_then(|value| value.parse::<u16>().ok())
                .filter(|port| *port != 0)
                .or_else(|| {
                    forwarded(ctx, "x-forwarded-host")
                        .and_then(|value| without_userinfo(value).split_once(':')?.1.parse().ok())
                })
                .or_else(|| metadata.map(|r| r.port))
                .into_lua(lua),
            "get_forwarded_prefix" => forwarded(ctx, "x-forwarded-prefix")
                .or_else(|| metadata.and_then(|r| r.forwarded_prefix.as_deref()))
                .into_lua(lua),
            "get_method" => up.method.as_str().into_lua(lua),
            "get_raw_path" => req.path.as_str().into_lua(lua),
            "get_forwarded_path" if forwarded(ctx, "x-forwarded-path").is_some() => {
                forwarded(ctx, "x-forwarded-path").into_lua(lua)
            }
            "get_path" | "get_forwarded_path" => kyorux_router::normalize_path(&req.path)
                .as_deref()
                .into_lua(lua),
            "get_path_with_query" => {
                path_with_query(&req.path, up.raw_query.as_deref()).into_lua(lua)
            }
            "get_raw_query" => up.raw_query.as_deref().unwrap_or_default().into_lua(lua),
            "get_query" | "get_query_arg" => {
                let key = if method == "get_query_arg" {
                    Some(next::<String>(lua, args)?)
                } else {
                    None
                };
                let max = next::<Option<usize>>(lua, args)?.unwrap_or(ctx.limits.query);
                if !(1..=1000).contains(&max) {
                    return Err(Error::runtime("max_args must be between 1 and 1000"));
                }
                let mut values = up.query_arguments_with_limit(max);
                if let Some(key) = key {
                    let value = values.remove(&key).unwrap_or_default();
                    // OpenResty returns the first value, including bare flags.
                    lua.to_value(value.get(0).unwrap_or(&value))
                        .map(nil_for_null)
                } else {
                    lua.to_value(&values)
                }
            }
            "get_header" => read_header(lua, &up.headers, next(lua, args)?),
            "get_headers" => headers(
                lua,
                &up.headers,
                next::<Option<usize>>(lua, args)?.unwrap_or(ctx.limits.request_headers),
            ),
            "get_http_version" => metadata.map(|r| version(r.version)).into_lua(lua),
            "get_start_time" => metadata
                .map(|r| r.started_at.as_millis() as u64)
                .into_lua(lua),
            "get_uri_captures" => {
                let named = lua.create_table()?;
                let unnamed = lua.create_table()?;
                for (key, value) in &ctx.uri_captures {
                    if let Ok(index) = key.parse::<usize>() {
                        unnamed.raw_set(index, value.as_str())?;
                    } else {
                        named.raw_set(key.as_str(), value.as_str())?;
                    }
                }
                let captures = lua.create_table()?;
                captures.raw_set("named", named)?;
                captures.raw_set("unnamed", unnamed)?;
                Ok(Value::Table(captures))
            }
            _ => Err(unsupported("kong.request", method)),
        }
    }

    fn upstream(&mut self, lua: &Lua, method: &str, args: &mut MultiValue) -> Result<Value> {
        self.before_upstream()?;
        let up = &mut self.ctx()?.upstream;
        match method {
            "set_method" => {
                let method: String = next(lua, args)?;
                up.method = Method::from_bytes(method.as_bytes()).map_err(Error::external)?;
            }
            "set_path" => {
                let path: mlua::LuaString = next(lua, args)?;
                if !path.as_bytes().starts_with(b"/") {
                    return Err(Error::runtime("path must start with /"));
                }
                up.path = Some(path.as_bytes().to_vec());
            }
            "set_raw_query" => up.raw_query = Some(next(lua, args)?),
            "set_query" => {
                let query = encode_value(lua, next::<Value>(lua, args)?)?;
                up.raw_query = Some(
                    kyorux_pdk::body::encode_form(
                        query
                            .as_object()
                            .ok_or_else(|| Error::runtime("query must be a table"))?,
                    )
                    .map_err(Error::external)?,
                );
            }
            "clear_query_arg" => up.clear_query_arg(&next::<String>(lua, args)?),
            "set_raw_body" => up.set_raw_body(bytes(next(lua, args)?)),
            "set_body" => {
                let value = encode_value(lua, next::<Value>(lua, args)?)?;
                let mime: Option<String> = next(lua, args)?;
                up.set_body(&value, mime.as_deref())
                    .map_err(Error::external)?;
            }
            _ => {
                let changes = header_changes(lua, method, args)?;
                for (name, values) in changes {
                    if name == header::HOST {
                        up.host = values.first().cloned();
                    }
                    if method != "add_header" {
                        up.clear_header(name.as_str());
                    }
                    for value in values {
                        up.headers.append(name.clone(), value);
                    }
                }
            }
        }
        Ok(Value::Nil)
    }

    fn response(&mut self, lua: &Lua, method: &str, args: &mut MultiValue) -> Result<Value> {
        match method {
            "get_status" | "get_header" | "get_headers" | "get_source" => {
                self.read_response()?;
                let status = self.log.and_then(|log| log.status);
                let source = self.log.map(|log| log.source);
                let ctx = self.ctx()?;
                return match method {
                    "get_status" => status
                        .or(ctx.response.status)
                        .map(|s| s.as_u16())
                        .into_lua(lua),
                    "get_header" => read_header(
                        lua,
                        &kyorux_pdk::ArgumentLimits::headers(
                            &ctx.response.headers,
                            ctx.limits.response_headers,
                        ),
                        next(lua, args)?,
                    ),
                    "get_headers" => headers(
                        lua,
                        &ctx.response.headers,
                        next::<Option<usize>>(lua, args)?.unwrap_or(ctx.limits.response_headers),
                    ),
                    _ => if ctx.response_exited {
                        "exit"
                    } else if source == Some(ResponseSource::Service)
                        || ctx.service_response_status.is_some()
                    {
                        "service"
                    } else {
                        "error"
                    }
                    .into_lua(lua),
                };
            }
            "get_raw_body" | "set_raw_body" => {
                self.check(self.phase == Phase::BodyFilter, "body_filter")?;
                let eof = self.eof;
                let body = &mut self.ctx()?.response_body;
                if method == "get_raw_body" {
                    return body
                        .collect_chunk(eof, MAX_COPY)
                        .map_err(Error::external)?
                        .map(|b| lua.create_string(b))
                        .transpose()?
                        .into_lua(lua);
                }
                body.set_raw_body(bytes(next(lua, args)?));
            }
            _ => {
                self.write_response()?;
                let head = &mut self.ctx()?.response;
                if method == "set_status" {
                    head.status = Some(status(lua, args)?);
                } else {
                    apply_headers(
                        &mut head.headers,
                        method,
                        header_changes(lua, method, args)?,
                    );
                }
            }
        }
        Ok(Value::Nil)
    }

    fn service_response(
        &mut self,
        lua: &Lua,
        method: &str,
        args: &mut MultiValue,
    ) -> Result<Value> {
        self.read_response()?;
        let ctx = self.ctx()?;
        match method {
            "get_status" => ctx
                .service_response_status
                .map(|s| s.as_u16())
                .into_lua(lua),
            "get_header" => read_header(
                lua,
                &kyorux_pdk::ArgumentLimits::headers(
                    &ctx.service_response_headers,
                    ctx.limits.response_headers,
                ),
                next(lua, args)?,
            ),
            "get_headers" => headers(
                lua,
                &ctx.service_response_headers,
                next::<Option<usize>>(lua, args)?.unwrap_or(ctx.limits.response_headers),
            ),
            _ => Err(unsupported("kong.service.response", method)),
        }
    }

    fn client(&mut self, lua: &Lua, method: &str, args: &mut MultiValue) -> Result<Value> {
        if method == "authenticate" {
            self.check(self.phase == Phase::Access, "access")?;
        }
        if !matches!(
            method,
            "get_ip" | "get_forwarded_ip" | "get_port" | "get_forwarded_port"
        ) {
            self.check(
                matches!(
                    self.phase,
                    Phase::Access | Phase::HeaderFilter | Phase::BodyFilter | Phase::Log
                ),
                "access, header_filter, body_filter, log",
            )?;
        }
        let ctx = self.ctx()?;
        let metadata = ctx.shared.get::<Request>();
        match method {
            "get_ip" => metadata
                .map_or(ctx.request.client_ip, |r| r.peer_ip)
                .to_string()
                .into_lua(lua),
            "get_forwarded_ip" => ctx.request.client_ip.to_string().into_lua(lua),
            "get_port" => metadata.map(|r| r.client_port).into_lua(lua),
            "get_forwarded_port" => metadata.map(|r| r.forwarded_client_port).into_lua(lua),
            "get_protocol" => ctx.request.scheme.as_str().into_lua(lua),
            "authenticate" => {
                let consumer: Option<Table> = next(lua, args)?;
                let credential: Option<Table> = next(lua, args)?;
                if consumer.is_none() && credential.is_none() {
                    return Err(Error::runtime(
                        "either credential or consumer must be provided",
                    ));
                }
                let consumer = consumer
                    .map(|row| -> Result<_> {
                        Ok(kyorux_pdk::Consumer {
                            id: row.raw_get("id")?,
                            username: row.raw_get("username")?,
                            custom_id: row.raw_get("custom_id")?,
                        })
                    })
                    .transpose()?;
                let credential = credential
                    .map(|row| -> Result<_> {
                        Ok(kyorux_pdk::Credential {
                            id: row.raw_get("id")?,
                            consumer_id: row
                                .raw_get::<Option<Table>>("consumer")?
                                .map(|row| row.raw_get("id"))
                                .transpose()?,
                        })
                    })
                    .transpose()?;
                ctx.client.authenticate(consumer, credential);
                Ok(Value::Nil)
            }
            "get_consumer" => {
                if let Some(c) = ctx.client.consumer() {
                    let result = lua.create_table()?;
                    result.raw_set("id", c.id.as_str())?;
                    result.raw_set("username", c.username.as_deref())?;
                    result.raw_set("custom_id", c.custom_id.as_deref())?;
                    Ok(Value::Table(result))
                } else {
                    Ok(Value::Nil)
                }
            }
            "get_credential" => {
                if let Some(c) = ctx.client.credential() {
                    let result = lua.create_table()?;
                    result.raw_set("id", c.id.as_str())?;
                    if let Some(id) = &c.consumer_id {
                        let consumer = lua.create_table()?;
                        consumer.raw_set("id", id.as_str())?;
                        result.raw_set("consumer", consumer)?;
                    }
                    Ok(Value::Table(result))
                } else {
                    Ok(Value::Nil)
                }
            }
            "load_consumer" => {
                let id: String = next(lua, args)?;
                let by_username: Option<bool> = next(lua, args)?;
                let consumer = ctx.entities().select("consumers", &id).or_else(|| {
                    (by_username == Some(true))
                        .then(|| ctx.entities().select_by("consumers", "username", &id))
                        .flatten()
                });
                consumer
                    .map(|value| lua.to_value(value.as_ref()))
                    .transpose()
                    .map(|v| v.unwrap_or(Value::Nil))
            }
            _ => Err(unsupported("kong.client", method)),
        }
    }

    fn variable(&mut self, lua: &Lua, key: &str) -> Result<Value> {
        if self.phase == Phase::Certificate {
            return if key == "ssl_server_name" {
                self.sni.into_lua(lua)
            } else {
                Ok(Value::Nil)
            };
        }
        let ctx = self.ctx()?;
        let meta = ctx.shared.get::<Request>();
        let req = &ctx.request;
        match key {
            "args" | "query_string" => ctx.upstream.raw_query.as_deref().into_lua(lua),
            "host" => req.host.as_str().into_lua(lua),
            "scheme" => req.scheme.as_str().into_lua(lua),
            "https" => (req.scheme == "https").then_some("on").into_lua(lua),
            "remote_addr" => req.client_ip.to_string().into_lua(lua),
            "remote_port" => meta
                .map(|r| r.forwarded_client_port.to_string())
                .into_lua(lua),
            "realip_remote_addr" => meta.map(|r| r.peer_ip.to_string()).into_lua(lua),
            "realip_remote_port" => meta.map(|r| r.client_port.to_string()).into_lua(lua),
            "server_port" => meta.map(|r| r.listener_port.to_string()).into_lua(lua),
            "request_uri" => path_with_query(&req.path, req.raw_query.as_deref()).into_lua(lua),
            "uri" | "document_uri" => kyorux_router::normalize_path(&req.path)
                .as_deref()
                .into_lua(lua),
            "request" => Ok(Value::String(lua.create_string(&ctx.request_line)?)),
            "request_method" => ctx.upstream.method.as_str().into_lua(lua),
            "request_id" | "kong_request_id" => meta.map(|r| r.id.as_str()).into_lua(lua),
            "ssl_server_name" => meta.and_then(|r| r.sni.as_deref()).into_lua(lua),
            "http2" => meta
                .map(|r| {
                    if r.version == Version::HTTP_2 {
                        "h2"
                    } else {
                        ""
                    }
                })
                .into_lua(lua),
            _ if key.starts_with("http_") => {
                read_header(lua, &ctx.upstream.headers, key[5..].replace('_', "-"))
            }
            _ if key.starts_with("arg_") => {
                let args = ctx.query_arguments();
                let value = args
                    .get(&key[4..])
                    .and_then(|value| value.get(0).or(Some(value)));
                lua.to_value(&value).map(nil_for_null)
            }
            _ => Ok(Value::Nil),
        }
    }

    fn body_argument(
        &mut self,
        lua: &Lua,
        operation: &str,
        args: &mut MultiValue,
    ) -> Result<Value> {
        self.check(self.phase == Phase::BodyFilter, "body_filter")?;
        let index: u8 = next(lua, args)?;
        let eof = self.eof;
        let body = &mut self.ctx()?.response_body;
        match (operation, index) {
            ("ngx.arg.get", 1) => body
                .get_raw_body()
                .map(|b| lua.create_string(b))
                .transpose()?
                .into_lua(lua),
            ("ngx.arg.get", 2) => eof.into_lua(lua),
            ("ngx.arg.set", 1) => {
                let value: Option<mlua::LuaString> = next(lua, args)?;
                body.set_chunk(value.map(bytes).unwrap_or_default());
                Ok(Value::Nil)
            }
            ("ngx.arg.set", 2) => {
                if next::<bool>(lua, args)? {
                    body.end();
                    Ok(Value::Nil)
                } else {
                    Err(Error::runtime("cannot clear ngx.arg[2]"))
                }
            }
            _ => Err(Error::runtime("ngx.arg index should be 1 or 2")),
        }
    }

    fn cache_read(&mut self, lua: &Lua, args: &mut MultiValue) -> Result<MultiValue> {
        let key: mlua::LuaString = next(lua, args)?;
        let cache = self.ctx()?.shared_dict("kyorux.serverless.cache");
        let Some(entry) = cache.get_bytes(&key.as_bytes()) else {
            return many([Value::Boolean(false)]);
        };
        let value: Json = serde_json::from_slice(&entry).map_err(Error::external)?;
        many([Value::Boolean(true), nil_for_null(lua.to_value(&value)?)])
    }

    fn cache_write(&mut self, lua: &Lua, args: &mut MultiValue) -> Result<Value> {
        let key: mlua::LuaString = next(lua, args)?;
        let options: Option<Table> = next(lua, args)?;
        let value: Value = next(lua, args)?;
        let cache = self.ctx()?.shared_dict("kyorux.serverless.cache");
        let data =
            serde_json::to_vec(&encode_value(lua, value.clone())?).map_err(Error::external)?;
        let ttl = options
            .as_ref()
            .map(|table| table.raw_get::<Option<f64>>("ttl"))
            .transpose()?
            .flatten()
            .filter(|seconds| *seconds > 0.0)
            .map(Duration::try_from_secs_f64)
            .transpose()
            .map_err(Error::external)?;
        if !cache.store_bytes(&key.as_bytes(), data.into(), ttl, false) {
            return Err(Error::runtime("kong.cache value too large"));
        }
        Ok(Value::Nil)
    }

    fn exit(&mut self, lua: &Lua, operation: &str, args: &mut MultiValue) -> Result<()> {
        self.write_response()?;
        let code: u16 = next(lua, args)?;
        let status = if operation == "ngx.exit" && (code == 0 || !self.output.is_empty()) {
            self.status.unwrap_or(StatusCode::OK)
        } else {
            valid_status(
                code,
                if operation == "response.error" {
                    400
                } else {
                    100
                },
            )?
        };
        let mut response = match operation {
            "ngx.exit" if !self.output.is_empty() => LocalResponse::new(status)
                .with_header(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"))
                .with_body(self.output.split().freeze()),
            "ngx.exit" if status.is_client_error() || status.is_server_error() => {
                let response = LocalResponse::error(status, None);
                if self.ctx()?.request.headers.contains_key(header::ACCEPT) {
                    response
                } else {
                    response.with_header(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static(kyorux_pdk::errors::PLAIN),
                    )
                }
            }
            "ngx.exit" => LocalResponse::new(status),
            "response.error" => {
                let message = match next::<Value>(lua, args)? {
                    Value::Nil => None,
                    Value::String(message) => Some(message.to_str()?.to_owned()),
                    table @ Value::Table(_) => Some(encode_value(lua, table)?.to_string()),
                    _ => return Err(Error::runtime("message must be a nil, a string or a table")),
                };
                LocalResponse::error(status, message.as_deref())
            }
            _ => match next::<Value>(lua, args)? {
                Value::Nil => LocalResponse::new(status),
                Value::String(body) => LocalResponse::new(status).with_body(bytes(body)),
                value @ Value::Table(_) => LocalResponse::json(status, &encode_value(lua, value)?),
                _ => return Err(Error::runtime("body must be a nil, string or table")),
            },
        };
        if let Some(headers) = next::<Option<Table>>(lua, args)? {
            apply_headers(
                &mut response.headers,
                "set_headers",
                parse_headers(headers)?,
            );
        }
        self.ctx()?.response_exited = true;
        self.response = Some(response);
        Ok(())
    }
}

fn many<const N: usize>(values: [Value; N]) -> Result<MultiValue> {
    Ok(values.into_iter().collect())
}

fn next<T: mlua::FromLua>(lua: &Lua, args: &mut MultiValue) -> Result<T> {
    T::from_lua(args.pop_front().unwrap_or(Value::Nil), lua)
}

fn unsupported(namespace: &str, member: &str) -> Error {
    Error::runtime(format!("unsupported Lua PDK member '{namespace}.{member}'"))
}

fn status(lua: &Lua, args: &mut MultiValue) -> Result<StatusCode> {
    valid_status(next(lua, args)?, 100)
}

fn valid_status(code: u16, min: u16) -> Result<StatusCode> {
    if !(min..=599).contains(&code) {
        return Err(Error::runtime(format!(
            "code must be a number between {min} and 599"
        )));
    }
    StatusCode::from_u16(code).map_err(Error::external)
}

fn path_with_query(path: &str, query: Option<&str>) -> String {
    query.map_or_else(|| path.to_owned(), |query| format!("{path}?{query}"))
}

fn version(version: Version) -> f64 {
    match version {
        Version::HTTP_09 => 0.9,
        Version::HTTP_10 => 1.0,
        Version::HTTP_2 => 2.0,
        Version::HTTP_3 => 3.0,
        _ => 1.1,
    }
}

fn nil_for_null(value: Value) -> Value {
    if value == Value::NULL {
        Value::Nil
    } else {
        value
    }
}

fn bytes(value: mlua::LuaString) -> Bytes {
    Bytes::copy_from_slice(&value.as_bytes())
}

fn without_userinfo(authority: &str) -> &str {
    authority
        .split_once('@')
        .map_or(authority, |(_, host)| host)
}

fn forwarded<'a>(ctx: &'a HttpCtx, name: &str) -> Option<&'a str> {
    let request = ctx.shared.get::<Request>()?;
    if !request.trust.is_trusted(request.peer_ip) {
        return None;
    }
    ctx.upstream.headers.get(name)?.to_str().ok()
}

pub(crate) const MAX_COPY: usize = 2 * 1024 * 1024;

fn text(lua: &Lua, args: MultiValue) -> Result<Vec<u8>> {
    let tostring: Function = lua.globals().get("tostring")?;
    let mut output = Vec::new();
    for arg in args {
        let text: mlua::LuaString = tostring.call(arg)?;
        if output.len().saturating_add(text.as_bytes().len()) > MAX_COPY {
            return Err(Error::runtime("Lua output too large"));
        }
        output.extend_from_slice(&text.as_bytes());
    }
    Ok(output)
}

fn log(lua: &Lua, ctx: Option<&HttpCtx>, level: &str, message: &[u8]) {
    let message = String::from_utf8_lossy(message);
    crate::traces::logs::lua(lua, ctx, level, &message);
    match level {
        "debug" | "8" => tracing::debug!(%message, "Lua serverless function"),
        "info" | "notice" | "6" | "7" => tracing::info!(%message, "Lua serverless function"),
        "warn" | "5" => tracing::warn!(%message, "Lua serverless function"),
        _ => tracing::error!(%message, "Lua serverless function"),
    }
}

fn read_header(lua: &Lua, headers: &HeaderMap, name: String) -> Result<Value> {
    let value = headers.get(&name).or_else(|| {
        name.contains('_')
            .then(|| headers.get(name.replace('_', "-")))
            .flatten()
    });
    value
        .map(|value| lua.create_string(value.as_bytes()))
        .transpose()?
        .into_lua(lua)
}

pub(crate) fn shared(lua: &Lua, extensions: &http::Extensions) -> Result<Value> {
    context_table(lua, extensions.get::<ContextValues>().map(|v| &v.shared))
}

fn context_table(lua: &Lua, value: Option<&Json>) -> Result<Value> {
    match value.filter(|v| !v.is_null()) {
        Some(value) => lua.to_value(value),
        None => Ok(Value::Table(lua.create_table()?)),
    }
}

pub(crate) fn headers(lua: &Lua, headers: &HeaderMap, max: usize) -> Result<Value> {
    if !(1..=1000).contains(&max) {
        return Err(Error::runtime("max_headers must be between 1 and 1000"));
    }
    let table = lua.create_table()?;
    let mut count = 0;
    for name in headers.keys() {
        let all: Vec<_> = headers
            .get_all(name)
            .into_iter()
            .take(max - count)
            .collect();
        count += all.len();
        if let [value] = all.as_slice() {
            table.raw_set(name.as_str(), lua.create_string(value.as_bytes())?)?;
        } else {
            let values = all
                .into_iter()
                .map(|value| lua.create_string(value.as_bytes()))
                .collect::<Result<Vec<_>>>()?;
            table.raw_set(name.as_str(), lua.create_sequence_from(values)?)?;
        }
        if count == max {
            break;
        }
    }
    let meta = lua.create_table()?;
    meta.raw_set(
        "__index",
        lua.create_function(|_, (table, name): (Table, String)| {
            table.raw_get::<Value>(name.to_ascii_lowercase().replace('_', "-"))
        })?,
    )?;
    meta.raw_set("__metatable", false)?;
    table.set_metatable(Some(meta))?;
    Ok(Value::Table(table))
}

type HeaderChanges = Vec<(HeaderName, Vec<HeaderValue>)>;

fn header_changes(lua: &Lua, method: &str, args: &mut MultiValue) -> Result<HeaderChanges> {
    if method == "set_headers" {
        return parse_headers(next(lua, args)?);
    }
    let name = parse_name(&next::<mlua::LuaString>(lua, args)?)?;
    let values = if method == "clear_header" {
        Vec::new()
    } else {
        header_values(next(lua, args)?)?
    };
    Ok(vec![(name, values)])
}

fn parse_headers(table: Table) -> Result<HeaderChanges> {
    table
        .pairs::<mlua::LuaString, Value>()
        .map(|pair| {
            let (name, value) = pair?;
            Ok((parse_name(&name)?, header_values(value)?))
        })
        .collect()
}

fn parse_name(name: &mlua::LuaString) -> Result<HeaderName> {
    HeaderName::from_bytes(&name.as_bytes()).map_err(Error::external)
}

fn header_values(value: Value) -> Result<Vec<HeaderValue>> {
    let scalar = |value| match value {
        Value::String(v) => HeaderValue::from_bytes(&v.as_bytes()).map_err(Error::external),
        Value::Integer(v) => Ok(HeaderValue::from(v)),
        Value::Number(v) => Ok(crate::number_header(v)),
        Value::Boolean(v) => Ok(HeaderValue::from_static(if v { "true" } else { "false" })),
        _ => Err(Error::runtime("invalid header value")),
    };
    match value {
        Value::Table(values) => values.sequence_values().map(|v| scalar(v?)).collect(),
        Value::Nil => Ok(Vec::new()),
        value => scalar(value).map(|v| vec![v]),
    }
}

fn apply_headers(headers: &mut HeaderMap, method: &str, changes: HeaderChanges) {
    for (name, values) in changes {
        if method != "add_header" {
            headers.remove(&name);
        }
        for value in values {
            headers.append(name.clone(), value);
        }
    }
}

fn encode_value(lua: &Lua, value: Value) -> Result<Json> {
    // Limit host-side work and recursion before asking serde to copy a Lua table.
    fn validate(value: &Value, depth: usize, left: &mut usize) -> Result<()> {
        let cost = match value {
            Value::String(value) => value.as_bytes().len().saturating_add(32),
            _ => 32,
        };
        if depth == 0 || cost > *left {
            return Err(Error::runtime("Lua table serialization limit exceeded"));
        }
        *left -= cost;
        if let Value::Table(table) = value {
            for pair in table.pairs::<Value, Value>() {
                let (key, value) = pair?;
                validate(&key, depth - 1, left)?;
                validate(&value, depth - 1, left)?;
            }
        }
        Ok(())
    }
    let mut remaining = MAX_COPY;
    validate(&value, 32, &mut remaining)?;
    lua.from_value(value)
}

pub(super) fn json_module(lua: &Lua, safe: bool) -> Result<Table> {
    let module = lua.create_table()?;
    module.raw_set("null", Value::NULL)?;
    fn result(lua: &Lua, value: Result<Value>, safe: bool) -> Result<MultiValue> {
        match value {
            Ok(value) => many([value]),
            Err(error) if safe => many([Value::Nil, error.to_string().into_lua(lua)?]),
            Err(error) => Err(error),
        }
    }
    module.raw_set(
        "encode",
        lua.create_function(move |lua, value: Value| {
            let encoded =
                encode_value(lua, value).and_then(|value| value.to_string().into_lua(lua));
            result(lua, encoded, safe)
        })?,
    )?;
    module.raw_set(
        "decode",
        lua.create_function(move |lua, value: mlua::LuaString| {
            let decoded = serde_json::from_slice::<Json>(&value.as_bytes())
                .map_err(Error::external)
                .and_then(|value| lua.to_value(&value));
            result(lua, decoded, safe)
        })?,
    )?;
    vm::protected(lua, module, "cjson")
}

fn call(lua: &Lua, operation: &str, args: MultiValue) -> Result<MultiValue> {
    lua.named_registry_value::<Function>(vm::DISPATCH)?
        .call((operation, args))
}

fn methods(lua: &Lua, path: &'static str, operations: &[(&str, &str)]) -> Result<Table> {
    let table = lua.create_table()?;
    for &(name, operation) in operations {
        let operation = operation.to_owned();
        table.raw_set(
            name,
            lua.create_function(move |lua, args: MultiValue| call(lua, &operation, args))?,
        )?;
    }
    namespace(lua, path, table, false)
}

fn namespace(lua: &Lua, path: &'static str, fields: Table, allow_missing: bool) -> Result<Table> {
    proxy(
        lua,
        path,
        move |_, key: String| {
            let value: Value = fields.raw_get(key.as_str())?;
            if !allow_missing && value.is_nil() {
                return Err(unsupported(path, &key));
            }
            Ok(value)
        },
        None,
    )
}

type Setter = fn(&Lua, Value, Value) -> Result<()>;

fn proxy(
    lua: &Lua,
    path: &'static str,
    read: impl Fn(&Lua, String) -> Result<Value> + 'static,
    write: Option<Setter>,
) -> Result<Table> {
    let meta = lua.create_table()?;
    meta.raw_set("__metatable", false)?;
    meta.raw_set(
        "__index",
        lua.create_function(move |lua, (_, key): (Table, String)| read(lua, key))?,
    )?;
    meta.raw_set(
        "__newindex",
        lua.create_function(move |lua, (_, key, value): (Table, Value, Value)| {
            write.map_or_else(
                || Err(Error::runtime(format!("{path} is read-only"))),
                |write| write(lua, key, value),
            )
        })?,
    )?;
    let table = lua.create_table()?;
    table.set_metatable(Some(meta))?;
    Ok(table)
}

pub(super) fn tables(lua: &Lua, settings: &LuaSettings) -> Result<(Table, Table)> {
    fn group(lua: &Lua, path: &'static str, prefix: &'static str, names: &str) -> Result<Table> {
        let fields = lua.create_table()?;
        for name in names.split_ascii_whitespace() {
            let operation = format!("{prefix}.{name}");
            fields.raw_set(
                name,
                lua.create_function(move |lua, args: MultiValue| call(lua, &operation, args))?,
            )?;
        }
        namespace(lua, path, fields, false)
    }
    let kong = lua.create_table()?;
    kong.raw_set("request", group(lua, "kong.request", "request", "get_scheme get_host get_port get_forwarded_scheme get_forwarded_host get_forwarded_port get_forwarded_path get_forwarded_prefix get_http_version get_method get_path get_raw_path get_raw_query get_path_with_query get_query_arg get_query get_header get_headers get_raw_body get_body get_start_time get_uri_captures")?)?;
    kong.raw_set("response", group(lua, "kong.response", "response", "get_status get_header get_headers get_source set_status set_header add_header clear_header set_headers get_raw_body set_raw_body exit error")?)?;
    kong.raw_set("client", group(lua, "kong.client", "client", "get_ip get_forwarded_ip get_port get_forwarded_port get_protocol get_consumer get_credential load_consumer authenticate")?)?;
    kong.raw_set(
        "log",
        group(
            lua,
            "kong.log",
            "log",
            "debug info notice warn err crit alert emerg serialize set_serialize_value",
        )?,
    )?;
    let service = lua.create_table()?;
    service.raw_set("request", group(lua, "kong.service.request", "upstream", "set_method set_path set_raw_query set_query clear_query_arg set_header add_header clear_header set_headers set_raw_body set_body")?)?;
    service.raw_set(
        "response",
        group(
            lua,
            "kong.service.response",
            "service_response",
            "get_status get_header get_headers",
        )?,
    )?;
    kong.raw_set("service", namespace(lua, "kong.service", service, false)?)?;
    kong.raw_set(
        "ctx",
        proxy(
            lua,
            "kong.ctx",
            |lua, key| match key.as_str() {
                "plugin" | "shared" => Ok(call(lua, &format!("ctx.{key}"), MultiValue::new())?
                    .pop_front()
                    .unwrap_or(Value::Nil)),
                _ => Err(unsupported("kong.ctx", &key)),
            },
            None,
        )?,
    )?;
    let configuration = lua.create_table()?;
    let names = if settings.plugins.is_empty() {
        vec!["bundled"]
    } else {
        settings.plugins.iter().map(String::as_str).collect()
    };
    configuration.raw_set("plugins", lua.create_sequence_from(names)?)?;
    configuration.raw_set(
        "untrusted_lua",
        if settings.mode == kyorux_pdk::LuaMode::On {
            "on"
        } else {
            "sandbox"
        },
    )?;
    kong.raw_set(
        "configuration",
        namespace(lua, "kong.configuration", configuration, true)?,
    )?;
    let cache = lua.create_table()?;
    let read = lua.create_function(|lua, args: MultiValue| call(lua, "cache.read", args))?;
    let write = lua.create_function(|lua, args: MultiValue| call(lua, "cache.write", args))?;
    // Invoke the Lua loader outside a scoped Rust callback so it can call the PDK.
    let get = lua
        .load(
            r#"
        local read, write = ...
        return function(_, key, options, loader, ...)
            local found, value = read(key)
            if found or loader == nil then return value end
            local value, err = loader(...)
            if err ~= nil then return nil, err end
            write(key, options, value)
            return value
        end
    "#,
        )
        .call::<Function>((read, write))?;
    cache.raw_set("get", get)?;
    kong.raw_set("cache", namespace(lua, "kong.cache", cache, true)?)?;
    let ip = lua.create_table()?;
    ip.raw_set(
        "is_trusted",
        lua.create_function(|lua, args: MultiValue| call(lua, "ip.is_trusted", args))?,
    )?;
    kong.raw_set("ip", namespace(lua, "kong.ip", ip, false)?)?;

    let ngx = lua.create_table()?;
    for name in ["say", "print", "exit", "log", "get_phase"] {
        let op = format!("ngx.{name}");
        ngx.raw_set(
            name,
            lua.create_function(move |lua, args: MultiValue| call(lua, &op, args))?,
        )?;
    }
    let req = methods(
        lua,
        "ngx.req",
        &[
            ("get_method", "request.get_method"),
            ("get_headers", "request.get_headers"),
            ("set_method", "upstream.set_method"),
            ("set_header", "upstream.set_header"),
            ("clear_header", "upstream.clear_header"),
            ("get_uri_args", "request.get_query"),
            ("read_body", "ngx.req.read_body"),
            ("get_body_data", "ngx.req.get_body_data"),
            ("get_post_args", "ngx.req.get_post_args"),
            ("set_body_data", "upstream.set_raw_body"),
        ],
    )?;
    ngx.raw_set("req", req)?;
    let vars = proxy(
        lua,
        "ngx.var",
        |lua, key| {
            Ok(call(
                lua,
                "ngx.var.get",
                [key.into_lua(lua)?].into_iter().collect(),
            )?
            .pop_front()
            .unwrap_or(Value::Nil))
        },
        Some(|lua, key, value| {
            call(lua, "ngx.var.set", [key, value].into_iter().collect()).map(|_| ())
        }),
    )?;
    ngx.raw_set("var", vars)?;
    ngx.raw_set(
        "header",
        proxy(
            lua,
            "ngx.header",
            |lua, key| {
                Ok(call(
                    lua,
                    "ngx.header.get",
                    [key.into_lua(lua)?].into_iter().collect(),
                )?
                .pop_front()
                .unwrap_or(Value::Nil))
            },
            Some(|lua, key, value| {
                call(
                    lua,
                    "response.set_header",
                    [key, value].into_iter().collect(),
                )
                .map(|_| ())
            }),
        )?,
    )?;
    let arg = lua.create_table()?;
    let arg_meta = lua.create_table()?;
    arg_meta.raw_set("__metatable", false)?;
    arg_meta.raw_set(
        "__index",
        lua.create_function(|lua, (_, index): (Table, Value)| {
            call(lua, "ngx.arg.get", [index].into_iter().collect())
        })?,
    )?;
    arg_meta.raw_set(
        "__newindex",
        lua.create_function(|lua, (_, index, value): (Table, Value, Value)| {
            call(lua, "ngx.arg.set", [index, value].into_iter().collect())
        })?,
    )?;
    arg.set_metatable(Some(arg_meta))?;
    ngx.raw_set("arg", arg)?;
    ngx.raw_set(
        "worker",
        namespace(
            lua,
            "ngx.worker",
            lua.create_table_from([("pid", lua.create_function(|_, ()| Ok(std::process::id()))?)])?,
            false,
        )?,
    )?;
    for (key, value) in [
        ("OK", 0),
        ("EMERG", 1),
        ("ALERT", 2),
        ("CRIT", 3),
        ("ERR", 4),
        ("WARN", 5),
        ("NOTICE", 6),
        ("INFO", 7),
        ("DEBUG", 8),
        ("HTTP_OK", 200),
        ("HTTP_CREATED", 201),
        ("HTTP_NO_CONTENT", 204),
        ("HTTP_BAD_REQUEST", 400),
        ("HTTP_UNAUTHORIZED", 401),
        ("HTTP_FORBIDDEN", 403),
        ("HTTP_NOT_FOUND", 404),
        ("HTTP_TOO_MANY_REQUESTS", 429),
        ("HTTP_INTERNAL_SERVER_ERROR", 500),
        ("HTTP_BAD_GATEWAY", 502),
        ("HTTP_SERVICE_UNAVAILABLE", 503),
    ] {
        ngx.raw_set(key, value)?;
    }
    let ngx = proxy(
        lua,
        "ngx",
        move |lua, key| match key.as_str() {
            "status" => Ok(call(lua, "ngx.status.get", MultiValue::new())?
                .pop_front()
                .unwrap_or(Value::Nil)),
            "ctx" => Ok(call(lua, "ngx.ctx", MultiValue::new())?
                .pop_front()
                .unwrap_or(Value::Nil)),
            _ => {
                let value: Value = ngx.raw_get(key.as_str())?;
                if value.is_nil() {
                    Err(unsupported("ngx", &key))
                } else {
                    Ok(value)
                }
            }
        },
        Some(|lua, key, value| {
            if key
                .as_string()
                .is_some_and(|key| key.as_bytes().as_ref() == b"status")
            {
                call(lua, "ngx.status.set", [value].into_iter().collect()).map(|_| ())
            } else {
                Err(Error::runtime("ngx field is read-only"))
            }
        }),
    )?;
    Ok((namespace(lua, "kong", kong, false)?, ngx))
}
