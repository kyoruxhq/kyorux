//! `request-termination`, ported from kyorux-gateway
//! `kong/plugins/request-termination/{handler,schema}.lua` at `cda855a6c`.

use std::sync::{Arc, LazyLock};

use async_trait::async_trait;
use http::{HeaderValue, StatusCode, header::CONTENT_TYPE};
use kyorux_pdk::schema::{ConfigReader, ERR_REQUIRED, validate_header_name};
use kyorux_pdk::{
    ConfigError, Flow, HttpCtx, LocalResponse, PdkResult, PluginFactory, PluginInstance,
    PluginScope,
};
use serde_json::{Map, Value, json};

pub const NAME: &str = "request-termination";

pub struct RequestTerminationFactory;

impl PluginFactory for RequestTerminationFactory {
    fn name(&self) -> &'static str {
        NAME
    }

    fn priority(&self) -> i32 {
        2
    }

    fn version(&self) -> &'static str {
        crate::KONG_VERSION
    }

    fn build(
        &self,
        config: &Value,
        _scope: PluginScope,
    ) -> Result<Arc<dyn PluginInstance>, Vec<ConfigError>> {
        let mut reader = ConfigReader::new(config);
        let status_code = reader.opt_number("status_code").unwrap_or(503.0);
        let message = reader.opt_string("message");
        let content_type = reader.opt_string("content_type");
        let body = reader.opt_string("body");
        let echo = reader.bool("echo", Some(false)).unwrap_or_default();
        let trigger = reader.opt_string("trigger");

        for field in ["status_code", "echo"] {
            if config.get(field).is_some_and(Value::is_null) {
                reader.error(field, ERR_REQUIRED);
            }
        }
        for (field, value) in [
            ("message", &message),
            ("content_type", &content_type),
            ("body", &body),
            ("trigger", &trigger),
        ] {
            if value.as_deref() == Some("") {
                reader.error(field, "length must be at least 1");
            }
        }
        if status_code.fract() != 0.0 {
            reader.error("status_code", "expected an integer");
        } else if !(100.0..=599.0).contains(&status_code) {
            reader.error("status_code", "value should be between 100 and 599");
        }
        if let Some(trigger) = &trigger
            && !trigger.is_empty()
            && let Err(error) = validate_header_name(trigger)
        {
            reader.error("trigger", error);
        }
        reader.finish().map_err(|mut errors| {
            for error in &mut errors {
                if error.path == "config.status_code" && error.message == "expected a number" {
                    error.message = "expected an integer".into();
                }
            }
            errors
        })?;

        let invalid = if message.is_some() && (content_type.is_some() || body.is_some()) {
            Some("message cannot be used with content_type or body")
        } else if content_type.is_some() && body.is_none() {
            Some("content_type requires a body")
        } else if echo && (content_type.is_some() || body.is_some()) {
            Some("echo cannot be used with content_type and body")
        } else {
            None
        };
        if let Some(error) = invalid {
            return Err(vec![ConfigError::new("config", error)]);
        }
        let status = StatusCode::from_u16(status_code as u16).expect("validated HTTP status code");
        let message = message.or_else(|| default_message(status).map(str::to_owned));
        let response = if let Some(body) = body {
            let mut response = LocalResponse::new(status).with_body(body);
            if let Some(content_type) = content_type {
                let header = HeaderValue::from_str(&content_type).map_err(|_| {
                    vec![ConfigError::new(
                        "config.content_type",
                        "invalid characters for a header value",
                    )]
                })?;
                response = response.with_header(CONTENT_TYPE, header);
            }
            response
        } else if let Some(message) = &message {
            LocalResponse::message(status, message)
        } else {
            LocalResponse::new(status)
        };
        Ok(Arc::new(RequestTermination {
            response,
            trigger,
            echo,
            message,
        }))
    }
}

fn default_message(status: StatusCode) -> Option<&'static str> {
    match status {
        StatusCode::UNAUTHORIZED => Some("Unauthorized"),
        StatusCode::NOT_FOUND => Some("Not found"),
        StatusCode::METHOD_NOT_ALLOWED => Some("Method not allowed"),
        StatusCode::INTERNAL_SERVER_ERROR => Some("An unexpected error occurred"),
        StatusCode::BAD_GATEWAY => Some("Bad Gateway"),
        StatusCode::SERVICE_UNAVAILABLE => Some("Service unavailable"),
        _ => None,
    }
}

struct RequestTermination {
    response: LocalResponse,
    trigger: Option<String>,
    echo: bool,
    message: Option<String>,
}

#[derive(Clone)]
pub struct EchoRequest {
    pub node_id: uuid::Uuid,
    pub port: u16,
}

impl RequestTermination {
    fn triggered(&self, ctx: &HttpCtx) -> bool {
        self.trigger.as_ref().is_none_or(|trigger| {
            let request = &ctx.upstream;
            request.headers.contains_key(trigger.as_str())
                || (trigger.contains('_')
                    && request.headers.contains_key(trigger.replace('_', "-")))
                || form_urlencoded::parse(
                    request.raw_query.as_deref().unwrap_or_default().as_bytes(),
                )
                .any(|(key, _)| key == *trigger)
        })
    }

    async fn echo(&self, ctx: &HttpCtx) -> LocalResponse {
        static HOSTNAME: LazyLock<String> = LazyLock::new(|| {
            std::fs::read_to_string("/proc/sys/kernel/hostname")
                .unwrap_or_default()
                .trim()
                .to_owned()
        });
        let mut headers = Map::new();
        let visible =
            kyorux_pdk::ArgumentLimits::headers(&ctx.upstream.headers, ctx.limits.request_headers);
        for name in visible.keys() {
            let values: Vec<_> = visible
                .get_all(name)
                .iter()
                .map(|value| String::from_utf8_lossy(value.as_bytes()))
                .collect();
            let value = match values.as_slice() {
                [value] => json!(value),
                _ => json!(values),
            };
            headers.insert(name.to_string(), value);
        }
        let mut named = Map::new();
        let mut unnamed = Vec::new();
        for (key, value) in &ctx.uri_captures {
            if let Ok(index) = key.parse::<usize>() {
                if index > 0 {
                    unnamed.resize(unnamed.len().max(index), Value::Null);
                    unnamed[index - 1] = json!(value);
                }
            } else {
                named.insert(key.clone(), json!(value));
            }
        }
        let mut request = json!({
            "scheme": ctx.request.scheme,
            "host": ctx.request.host,
            "headers": headers,
            "query": ctx.query_arguments(),
            "method": ctx.upstream.method.as_str(),
            "path": ctx.request.path,
            "uri_captures": {"named": named, "unnamed": unnamed},
        });
        if let Ok((body, _)) = ctx.get_body(None, None, None).await {
            request["body"] = body;
        }
        if let Ok(body) = ctx.get_raw_body(None)
            && !body.is_empty()
        {
            request["raw_body"] = json!(String::from_utf8_lossy(body));
        }
        let mut response = json!({"request": request});
        if let Some(message) = &self.message {
            response["message"] = json!(message);
        }
        if let Some(meta) = ctx.shared.get::<EchoRequest>() {
            response["request"]["port"] = json!(meta.port);
            response["kong"] = json!({
                "node_id": meta.node_id,
                "worker_pid": std::process::id(),
                "hostname": &*HOSTNAME,
            });
        }
        if let Some(route) = &ctx.route {
            for (key, entity, id) in [
                ("matched_route", "routes", Some(route.route_id.as_str())),
                ("matched_service", "services", route.service_id.as_deref()),
            ] {
                if let Some(value) = id.and_then(|id| ctx.entities().select(entity, id)) {
                    response[key] = (*value).clone();
                }
            }
        }
        LocalResponse::json(self.response.status, &response)
    }
}

#[async_trait]
impl PluginInstance for RequestTermination {
    fn instrumented_phases(&self) -> kyorux_pdk::InstrumentedPhases {
        kyorux_pdk::InstrumentedPhases {
            access: true,
            header_filter: false,
        }
    }

    fn needs_request_body(&self) -> bool {
        self.echo
    }

    fn needs_request_body_for(&self, ctx: &HttpCtx) -> bool {
        self.echo && self.triggered(ctx)
    }

    async fn access(&self, ctx: &mut HttpCtx) -> PdkResult<Flow> {
        if !self.triggered(ctx) {
            return Ok(Flow::Continue);
        }
        let response = if self.echo {
            self.echo(ctx).await
        } else {
            self.response.clone()
        };
        Ok(Flow::Exit(response))
    }
}

#[cfg(test)]
mod tests;
