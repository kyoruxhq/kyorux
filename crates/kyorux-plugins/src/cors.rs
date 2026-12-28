//! Native port of Kong's CORS plugin.

use std::sync::Arc;

use async_trait::async_trait;
use http::header::{
    ACCESS_CONTROL_ALLOW_CREDENTIALS, ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS,
    ACCESS_CONTROL_ALLOW_ORIGIN, ACCESS_CONTROL_EXPOSE_HEADERS, ACCESS_CONTROL_MAX_AGE,
    ACCESS_CONTROL_REQUEST_HEADERS, ACCESS_CONTROL_REQUEST_METHOD, CONTENT_LENGTH, ORIGIN, VARY,
};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use kyorux_pdk::schema::{ConfigReader, ERR_REQUIRED};
use kyorux_pdk::{
    ConfigError, Flow, HttpCtx, LocalResponse, PdkResult, PluginFactory, PluginInstance,
    PluginScope,
};
use serde_json::Value;

use crate::{escape_header_value, number_header};

mod origin;
use origin::{OriginMatcher, Origins};

const METHODS: &[&str] = &[
    "GET", "HEAD", "PUT", "PATCH", "POST", "DELETE", "OPTIONS", "TRACE", "CONNECT",
];
const REQUEST_PRIVATE_NETWORK: HeaderName =
    HeaderName::from_static("access-control-request-private-network");
const ALLOW_PRIVATE_NETWORK: HeaderName =
    HeaderName::from_static("access-control-allow-private-network");
const TRUE: HeaderValue = HeaderValue::from_static("true");
// Kong's PDK uses a space so OpenResty sends an empty header.
const EMPTY_HEADER: HeaderValue = HeaderValue::from_static(" ");

pub struct CorsFactory;

impl PluginFactory for CorsFactory {
    fn name(&self) -> &'static str {
        "cors"
    }

    fn priority(&self) -> i32 {
        2000
    }

    fn no_consumer(&self) -> bool {
        true
    }

    fn version(&self) -> &'static str {
        crate::KONG_VERSION
    }

    fn build(
        &self,
        config: &Value,
        scope: PluginScope,
    ) -> Result<Arc<dyn PluginInstance>, Vec<ConfigError>> {
        if scope.consumer_id.is_some() {
            return Err(vec![ConfigError::new("consumer", "value must be null")]);
        }

        // An empty Lua table is both an empty record and an empty array.
        let config = if config.as_array().is_some_and(Vec::is_empty) {
            &Value::Null
        } else {
            config
        };
        let mut r = ConfigReader::new(config);
        let origins = read_array(&mut r, "origins", OriginMatcher::parse).unwrap_or_default();
        let headers = read_header_list(&mut r, "headers");
        let exposed_headers = read_header_list(&mut r, "exposed_headers");
        let methods = read_array(&mut r, "methods", |method| {
            if METHODS.contains(&method) {
                Ok(method)
            } else {
                Err(format!("expected one of: {}", METHODS.join(", ")))
            }
        });
        let methods = methods.as_deref().unwrap_or(METHODS);
        let methods = if methods.is_empty() {
            EMPTY_HEADER
        } else {
            header_value(&methods.join(","))
        };
        let max_age = r.opt_number("max_age").map(number_header);
        let credentials = required_bool(&mut r, "credentials");
        let private_network = required_bool(&mut r, "private_network");
        let preflight_continue = required_bool(&mut r, "preflight_continue");
        r.finish()?;

        Ok(Arc::new(Cors {
            origins: Origins::new(origins),
            headers,
            exposed_headers,
            methods,
            max_age,
            credentials,
            private_network,
            preflight_continue,
        }))
    }
}

fn read_array<'a, T>(
    r: &mut ConfigReader<'a>,
    field: &'static str,
    parse: impl Fn(&'a str) -> Result<T, String>,
) -> Option<Vec<T>> {
    match r.value(field) {
        None | Some(Value::Null) => None,
        Some(Value::Array(items)) => Some(
            items
                .iter()
                .enumerate()
                .filter_map(|(i, item)| {
                    let value = match item {
                        Value::String(s) => parse(s),
                        Value::Null => Err(ERR_REQUIRED.into()),
                        _ => Err("expected a string".into()),
                    };
                    value
                        .map_err(|error| r.error(&format!("{field}[{i}]"), error))
                        .ok()
                })
                .collect(),
        ),
        Some(Value::Object(map)) if map.is_empty() => Some(Vec::new()),
        Some(_) => {
            r.error(field, "expected an array");
            None
        }
    }
}

fn read_header_list(r: &mut ConfigReader<'_>, field: &'static str) -> Option<HeaderValue> {
    let values = read_array(r, field, |value| {
        if value.is_empty() {
            Err("length must be at least 1".into())
        } else if value.contains('\0') {
            Err("NUL is not supported in a header value".into())
        } else {
            Ok(value)
        }
    })?;
    if values.is_empty() {
        return None;
    }

    Some(escape_header_value(&values.join(",")))
}

fn required_bool(r: &mut ConfigReader<'_>, field: &'static str) -> bool {
    if r.value(field).is_some_and(Value::is_null) {
        r.error(field, ERR_REQUIRED);
    }
    r.bool(field, Some(false)).unwrap_or_default()
}

fn header_value(value: &str) -> HeaderValue {
    HeaderValue::from_str(value).expect("valid response header value")
}

struct Cors {
    origins: Origins,
    headers: Option<HeaderValue>,
    exposed_headers: Option<HeaderValue>,
    methods: HeaderValue,
    max_age: Option<HeaderValue>,
    credentials: bool,
    private_network: bool,
    preflight_continue: bool,
}

#[derive(Clone, Copy)]
struct SkipResponseHeaders;

impl Cors {
    fn configure_origin(
        &self,
        origin: Option<&HeaderValue>,
        response: &mut HeaderMap,
        header_filter: bool,
    ) {
        let vary = |response: &mut HeaderMap| {
            if header_filter {
                response.append(VARY, HeaderValue::from_static("Origin"));
            } else {
                response.insert(VARY, HeaderValue::from_static("Origin"));
            }
        };
        if !matches!(self.origins, Origins::Any) {
            vary(response);
        }
        let (allow_all, allowed) = self.origins.resolve(origin);
        if let Some(allowed) = allowed {
            response.insert(ACCESS_CONTROL_ALLOW_ORIGIN, allowed);
        } else {
            response.remove(ACCESS_CONTROL_ALLOW_ORIGIN);
        }

        if self.credentials {
            if !allow_all {
                response.insert(ACCESS_CONTROL_ALLOW_CREDENTIALS, TRUE);
            } else if let Some(origin) = origin {
                vary(response);
                response.insert(ACCESS_CONTROL_ALLOW_ORIGIN, origin.clone());
                response.insert(ACCESS_CONTROL_ALLOW_CREDENTIALS, TRUE);
            }
        }
    }
}

fn request_origin(headers: &HeaderMap) -> Option<&HeaderValue> {
    headers.get(ORIGIN).filter(|origin| !origin.is_empty())
}

#[async_trait]
impl PluginInstance for Cors {
    fn instrumented_phases(&self) -> kyorux_pdk::InstrumentedPhases {
        kyorux_pdk::InstrumentedPhases {
            access: true,
            header_filter: true,
        }
    }

    async fn access(&self, ctx: &mut HttpCtx) -> PdkResult<Flow> {
        let request = &ctx.request.headers;
        let origin = request_origin(request);
        if ctx.request.method != Method::OPTIONS
            || origin.is_none()
            || !request.contains_key(ACCESS_CONTROL_REQUEST_METHOD)
        {
            return Ok(Flow::Continue);
        }

        ctx.shared.insert(SkipResponseHeaders);
        if self.preflight_continue {
            return Ok(Flow::Continue);
        }

        let response = &mut ctx.response.headers;
        self.configure_origin(origin, response, false);
        let headers = self
            .headers
            .as_ref()
            .or_else(|| request.get(ACCESS_CONTROL_REQUEST_HEADERS));
        if let Some(headers) = headers {
            let headers = if headers.is_empty() {
                EMPTY_HEADER
            } else {
                headers.clone()
            };
            response.insert(ACCESS_CONTROL_ALLOW_HEADERS, headers);
        } else {
            response.remove(ACCESS_CONTROL_ALLOW_HEADERS);
        }
        response.insert(ACCESS_CONTROL_ALLOW_METHODS, self.methods.clone());
        if let Some(max_age) = &self.max_age {
            response.insert(ACCESS_CONTROL_MAX_AGE, max_age.clone());
        }
        if self.private_network && request.get(REQUEST_PRIVATE_NETWORK) == Some(&TRUE) {
            response.insert(ALLOW_PRIVATE_NETWORK, TRUE);
        }

        let mut local = LocalResponse::new(StatusCode::OK);
        local.headers.clone_from(response);
        Ok(Flow::Exit(local.with_header(
            CONTENT_LENGTH,
            HeaderValue::from_static("0"),
        )))
    }

    fn header_filter(&self, ctx: &mut HttpCtx) -> PdkResult<()> {
        if ctx.shared.get::<SkipResponseHeaders>().is_none() {
            let response = &mut ctx.response.headers;
            self.configure_origin(request_origin(&ctx.request.headers), response, true);
            if let Some(headers) = &self.exposed_headers {
                response.insert(ACCESS_CONTROL_EXPOSE_HEADERS, headers.clone());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
