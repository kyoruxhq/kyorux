use std::collections::HashMap;
use std::sync::{Arc, LazyLock};

use async_trait::async_trait;
use http::{HeaderValue, Method, StatusCode, header};
use kyorux_pdk::{
    ConfigError, Flow, HttpCtx, InstrumentedPhases, PdkResult, PluginFactory, PluginInstance,
    PluginScope, schema::ConfigReader,
};
use prost_reflect::{DynamicMessage, MethodDescriptor, Value as FieldValue};
use regex::Regex;
use serde_json::{Map, Value};

use super::{
    Decoder, MISSING_PROTO, TranscodedResponse, bad_request, cors, preflight, proto, set_upstream,
};

pub(crate) struct Factory;

pub const NAME: &str = "grpc-gateway";

impl PluginFactory for Factory {
    fn name(&self) -> &'static str {
        NAME
    }
    fn priority(&self) -> i32 {
        998
    }
    fn version(&self) -> &'static str {
        crate::KONG_VERSION
    }

    fn build(
        &self,
        config: &Value,
        _: PluginScope,
    ) -> Result<Arc<dyn PluginInstance>, Vec<ConfigError>> {
        let mut reader = ConfigReader::new(config);
        let file = super::proto_path(&mut reader);
        let routes = file.as_deref().and_then(|path| {
            Routes::compile(path)
                .map_err(|e| reader.error("proto", e))
                .ok()
        });
        reader.finish()?;
        Ok(Arc::new(Gateway { routes }))
    }
}

type RoutesByMethod = HashMap<Method, Vec<Binding>>;

struct Routes(RoutesByMethod);

impl Routes {
    fn compile(path: &str) -> Result<Self, String> {
        let file = proto::compile(path)?;
        let mut routes = HashMap::<_, Vec<_>>::new();
        if let Some(http) = file.parent_pool().get_extension_by_name("google.api.http") {
            for method in proto::methods(&file) {
                let options = method.options();
                if options.has_extension(&http)
                    && let Some(rule) = options.get_extension(&http).as_message()
                {
                    Self::add_binding(&mut routes, &method, rule)?;
                    if let Some(extra) = rule.get_field_by_name("additional_bindings")
                        && let Some(list) = extra.as_list()
                    {
                        for binding in list.iter().filter_map(FieldValue::as_message) {
                            Self::add_binding(&mut routes, &method, binding)?;
                        }
                    }
                }
            }
        }
        Ok(Self(routes))
    }

    fn add_binding(
        routes: &mut RoutesByMethod,
        rpc: &MethodDescriptor,
        rule: &DynamicMessage,
    ) -> Result<(), String> {
        for method in [
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
        ] {
            if let Some(template) = proto::string_field(rule, &method.as_str().to_ascii_lowercase())
            {
                let (pattern, variables) = path_pattern(&template)
                    .map_err(|e| format!("invalid HTTP binding {template:?}: {e}"))?;
                routes.entry(method).or_default().push(Binding {
                    pattern,
                    variables,
                    path: proto::rpc_path(rpc),
                    rpc: rpc.clone(),
                    body: proto::string_field(rule, "body"),
                });
            }
        }
        Ok(())
    }

    fn lookup(
        &self,
        method: &Method,
        path: &str,
    ) -> Result<(&Binding, Map<String, Value>), String> {
        let bindings = self.0.get(method).ok_or_else(|| {
            format!(
                "failed to transcode .proto file Unknown method {:?}",
                method.as_str().to_ascii_lowercase()
            )
        })?;
        for binding in bindings {
            if let Some(matches) = binding.pattern.captures(path) {
                let values = binding
                    .variables
                    .iter()
                    .zip(matches.iter().skip(1))
                    .filter_map(|(name, m)| {
                        Some((name.clone(), Value::String(m?.as_str().to_owned())))
                    })
                    .collect();
                return Ok((binding, values));
            }
        }
        Err(format!(
            "failed to transcode .proto file Unknown path {path:?}"
        ))
    }
}

struct Binding {
    pattern: Regex,
    variables: Vec<String>,
    path: String,
    rpc: MethodDescriptor,
    body: Option<String>,
}

fn path_pattern(template: &str) -> Result<(Regex, Vec<String>), regex::Error> {
    static VARIABLE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\{([-_.~0-9a-zA-Z]+)(?:=([-*/_.~0-9a-zA-Z]+))?\}").expect("fixed pattern")
    });
    let mut pattern = String::from("^");
    let mut variables = Vec::new();
    let mut offset = 0;
    for capture in VARIABLE.captures_iter(template) {
        let matched = capture.get(0).expect("whole match");
        pattern.push_str(&regex::escape(&template[offset..matched.start()]));
        offset = matched.end();
        variables.push(capture[1].to_owned());
        pattern.push('(');
        for (i, segment) in capture
            .get(2)
            .map_or("*", |m| m.as_str())
            .split('/')
            .enumerate()
        {
            if i != 0 {
                pattern.push('/')
            };
            match segment {
                "*" => pattern.push_str("[^/]+"),
                "**" => pattern.push_str(".+"),
                value => pattern.push_str(&regex::escape(value)),
            }
        }
        pattern.push(')');
    }
    pattern.push_str(&regex::escape(&template[offset..]));
    pattern.push('$');
    Ok((Regex::new(&pattern)?, variables))
}

struct Gateway {
    routes: Option<Routes>,
}

#[derive(Clone)]
struct Response(Decoder);

#[async_trait]
impl PluginInstance for Gateway {
    fn instrumented_phases(&self) -> InstrumentedPhases {
        InstrumentedPhases {
            access: true,
            header_filter: true,
        }
    }

    fn needs_request_body_for(&self, ctx: &HttpCtx) -> bool {
        ctx.request.method != Method::OPTIONS
            && self
                .routes
                .as_ref()
                .and_then(|routes| routes.0.get(&ctx.request.method))
                .is_some_and(|bindings| {
                    let path = super::request_path(ctx);
                    bindings
                        .iter()
                        .any(|b| b.body.is_some() && b.pattern.is_match(&path))
                })
    }

    async fn access(&self, ctx: &mut HttpCtx) -> PdkResult<Flow> {
        let origin = HeaderValue::from_static("*");
        cors(ctx, &origin);
        if ctx.request.method == Method::OPTIONS {
            return Ok(preflight(
                origin,
                "application/json",
                "GET,POST,PATCH,DELETE",
                "content-type",
            ));
        }
        let Some(routes) = &self.routes else {
            return Ok(bad_request(MISSING_PROTO));
        };
        let path = super::request_path(ctx);
        let (binding, path_values) = match routes.lookup(&ctx.request.method, &path) {
            Ok(binding) => binding,
            Err(e) => return Ok(bad_request(e)),
        };
        let input = binding.rpc.input();
        let mut payload = Map::new();
        if let Some(field) = &binding.body {
            if let Ok(body) = ctx.get_raw_body(None)
                && !body.is_empty()
            {
                let data: Value = match serde_json::from_slice(body) {
                    Ok(value) => value,
                    Err(e) => return Ok(bad_request(json_error(&e, body))),
                };
                if field == "*" {
                    match data {
                        Value::Object(object) => payload.extend(object),
                        Value::Array(_) => {}
                        _ => return Ok(bad_request("body must be a table")),
                    }
                } else {
                    payload.insert(field.clone(), data);
                }
            }
        } else {
            for (field, values) in proto::query(ctx.request.raw_query.as_deref()) {
                proto::set_query_field(&input, &mut payload, &field, values);
            }
        }
        // The HTTP binding owns its path fields, including nested fields.
        for (field, value) in path_values {
            proto::set_path_field(&mut payload, &field, value);
        }
        let body = match proto::encode(input, Value::Object(payload)) {
            Ok(body) => body,
            Err(e) => return Ok(bad_request(e)),
        };
        set_upstream(ctx, body);
        ctx.upstream.path = Some(binding.path.as_bytes().to_owned());
        ctx.upstream.raw_query = None;
        ctx.upstream.method = Method::POST;
        ctx.shared
            .insert(Response(Decoder::new(binding.rpc.output())));
        ctx.shared.insert(TranscodedResponse);
        Ok(Flow::Continue)
    }

    fn header_filter(&self, ctx: &mut HttpCtx) -> PdkResult<()> {
        if ctx.request.method != Method::OPTIONS {
            if ctx.shared.get::<Response>().is_some() {
                ctx.response.set_header(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                );
                ctx.response_body.chunks();
            }
            if let Some(code) = ctx
                .response
                .headers
                .get("grpc-status")
                .and_then(|v| v.to_str().ok()?.parse::<u16>().ok())
            {
                let status = match code {
                    0 => 200,
                    1 => 499,
                    3 | 9 | 11 => 400,
                    4 => 504,
                    5 => 404,
                    6 | 10 => 409,
                    7 => 403,
                    8 => 429,
                    14 => 503,
                    16 => 401,
                    _ => 500,
                };
                ctx.response.status = StatusCode::from_u16(status).ok();
            }
        }
        Ok(())
    }

    fn body_filter(&self, ctx: &mut HttpCtx, chunk: &[u8], end: bool) -> PdkResult<()> {
        if let Some(Response(decoder)) = ctx.shared.get_mut::<Response>() {
            let mut json = decoder.decode(chunk, false)?;
            if end && json.is_empty() {
                json = std::mem::take(&mut decoder.buffer);
            }
            ctx.response_body.set_chunk(json.freeze());
        }
        Ok(())
    }
}

fn json_error(error: &serde_json::Error, body: &[u8]) -> String {
    if error.is_eof() && error.to_string().starts_with("EOF while parsing a string") {
        return format!(
            "decode json err: Expected value but found unexpected end of string at character {}",
            body.len() + 1
        );
    }
    format!("decode json err: {error}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn path_bindings_take_precedence_over_query_and_json_body() {
        // Rust-only: the reference allows payload fields to overwrite path variables.
        use kyorux_pdk::{MemoryStore, RequestInfo, SharedDicts};
        let file = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../compat/fixtures/grpc/echo.proto");
        let routes = Routes::compile(file.to_str().unwrap()).unwrap();
        let (binding, _) = routes.lookup(&Method::GET, "/v1/echo/from-path").unwrap();
        let input = binding.rpc.input();
        let gateway = Gateway {
            routes: Some(routes),
        };
        for (method, query, body) in [
            (Method::GET, Some("greeting=from-query&enabled=true"), ""),
            (
                Method::POST,
                None,
                r#"{"greeting":"from-body","enabled":true}"#,
            ),
        ] {
            let mut ctx = HttpCtx::new(
                RequestInfo {
                    method,
                    scheme: "http".into(),
                    host: "example.test".into(),
                    path: "/v1/echo/from-path".into(),
                    raw_query: query.map(str::to_owned),
                    headers: http::HeaderMap::new(),
                    client_ip: "127.0.0.1".parse().unwrap(),
                },
                Arc::new(MemoryStore::default()),
                Arc::new(SharedDicts::new()),
            );
            ctx.upstream
                .load_body(bytes::Bytes::from_static(body.as_bytes()));
            assert!(matches!(
                gateway.access(&mut ctx).await.unwrap(),
                Flow::Continue
            ));
            let frame = ctx.get_raw_body(None).unwrap();
            let decoded = DynamicMessage::decode(input.clone(), frame.slice(5..)).unwrap();
            assert_eq!(
                decoded.get_field_by_name("greeting").unwrap().as_ref(),
                &FieldValue::String("from-path".into())
            );
            assert_eq!(
                decoded.get_field_by_name("enabled").unwrap().as_ref(),
                &FieldValue::Bool(true)
            );
        }
    }

    #[test]
    fn nested_path_binding_preserves_other_body_fields() {
        // Rust-only: path fields remain authoritative within nested messages.
        let mut payload = serde_json::json!({"book":{"name":"body", "title":"title"}})
            .as_object()
            .unwrap()
            .clone();
        proto::set_path_field(&mut payload, "book.name", Value::from("path"));
        assert_eq!(
            Value::Object(payload),
            serde_json::json!({"book":{"name":"path", "title":"title"}})
        );
    }

    #[test]
    fn captures_literal_and_multi_segment_bindings() {
        let (pattern, fields) = path_pattern("/v1.0/{book.name=books/*}/{file=**}:read").unwrap();
        let captures = pattern.captures("/v1.0/books/12/a/b:read").unwrap();
        assert_eq!(fields, ["book.name", "file"]);
        assert_eq!(&captures[1], "books/12");
        assert_eq!(&captures[2], "a/b");
        assert!(!pattern.is_match("/v1X0/books/12/a/b:read"));
    }
}
