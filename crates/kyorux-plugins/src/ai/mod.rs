//! Kong's bundled AI plugins and shared LLM drivers.
use std::sync::Arc;

use http::StatusCode;
use kyorux_pdk::{
    ConfigError, Flow, HttpCtx, LocalResponse, LogFields, PluginFactory, PluginInstance,
    PluginScope, PluginSupport, schema::ConfigReader,
};
use serde_json::{Value, json};

mod cloud;
mod drivers;
mod prompt;
mod proxy;
mod schema;
mod stream;
mod transformer;
mod transport;

pub use proxy::{BufferedProxy, StreamTarget, transport_error};
pub use transformer::RoutedService;

pub const PROXY: &str = "ai-proxy";
pub const RESPONSE_TRANSFORMER: &str = "ai-response-transformer";

const JSON_REQUIRED: &str = "this LLM route only supports application/json requests";

#[derive(Clone, Copy)]
pub enum Factory {
    Proxy,
    RequestTransformer,
    ResponseTransformer,
    Decorator,
    Guard,
    Template,
}

impl PluginFactory for Factory {
    fn name(&self) -> &'static str {
        match self {
            Self::Proxy => PROXY,
            Self::RequestTransformer => "ai-request-transformer",
            Self::ResponseTransformer => RESPONSE_TRANSFORMER,
            Self::Decorator => "ai-prompt-decorator",
            Self::Guard => "ai-prompt-guard",
            Self::Template => "ai-prompt-template",
        }
    }

    fn priority(&self) -> i32 {
        match self {
            Self::Proxy => 770,
            Self::RequestTransformer => 777,
            Self::ResponseTransformer => 768,
            Self::Decorator => 772,
            Self::Guard => 771,
            Self::Template => 773,
        }
    }

    fn version(&self) -> &'static str {
        crate::KONG_VERSION
    }

    fn no_consumer(&self) -> bool {
        matches!(self, Self::RequestTransformer)
    }

    fn build_for_revision(
        &self,
        value: &Value,
        scope: PluginScope,
        id: &str,
        protocols: &[&str],
    ) -> Result<PluginSupport, Vec<ConfigError>> {
        if protocols
            .iter()
            .any(|protocol| !matches!(*protocol, "http" | "https" | "grpc" | "grpcs"))
        {
            return Err(vec![ConfigError::new(
                "protocols",
                "expected HTTP protocols",
            )]);
        }
        self.build_instance(value, scope, id)
            .map(PluginSupport::Native)
    }

    fn build(
        &self,
        value: &Value,
        scope: PluginScope,
    ) -> Result<Arc<dyn PluginInstance>, Vec<ConfigError>> {
        self.build_instance(value, scope, "")
    }
}

impl Factory {
    fn build_instance(
        self,
        value: &Value,
        scope: PluginScope,
        id: &str,
    ) -> Result<Arc<dyn PluginInstance>, Vec<ConfigError>> {
        if self.no_consumer() && scope.consumer_id.is_some() {
            return Err(vec![ConfigError::new("consumer", "must be null")]);
        }
        let mut reader = ConfigReader::new(value);
        let instance: Arc<dyn PluginInstance> = match self {
            Self::Proxy => {
                let config = proxy::Options::parse(&mut reader, value);
                reader.finish()?;
                return Ok(Arc::new(proxy::AiProxy::new(config, id)?));
            }
            Self::RequestTransformer | Self::ResponseTransformer => {
                let response = matches!(self, Self::ResponseTransformer);
                let options = transformer::Options::parse(&mut reader, value, response);
                reader.finish()?;
                return Ok(Arc::new(transformer::Transformer::new(
                    options,
                    response,
                    self.name(),
                    id,
                )?));
            }
            Self::Decorator => Arc::new(prompt::Decorator::parse(&mut reader, value)),
            Self::Guard => Arc::new(prompt::Guard::parse(&mut reader, value)),
            Self::Template => Arc::new(prompt::Template::parse(&mut reader, value)),
        };
        reader.finish()?;
        Ok(instance)
    }
}

fn truthy(value: &Value) -> bool {
    !matches!(value, Value::Null | Value::Bool(false))
}

fn ai_error(status: StatusCode, message: &str) -> Flow {
    Flow::Exit(error_response(status, message))
}

fn error_response(status: StatusCode, message: &str) -> LocalResponse {
    LocalResponse::json(status, &json!({"error": {"message": message}}))
}

fn log_fields(ctx: &mut HttpCtx) -> &mut LogFields {
    if ctx.shared.get::<LogFields>().is_none() {
        ctx.shared.insert(LogFields::default());
    }
    ctx.shared
        .get_mut::<LogFields>()
        .expect("log fields inserted")
}

fn log_field(ctx: &mut HttpCtx, path: &[&str], value: Value) {
    let extra = log_fields(ctx);
    let mut field = extra.fields.entry("ai").or_insert_with(|| json!({}));
    for part in path {
        field = &mut field[*part];
    }
    *field = value;
}

fn protect_text(log: &mut LogFields, value: String) {
    if value.is_empty() {
        return;
    }
    let encoded = crate::serverless::uri_encode(value.as_bytes());
    if encoded != value {
        log.private_values.push(encoded);
    }
    let escaped = Value::from(value.as_str()).to_string();
    let escaped = &escaped[1..escaped.len() - 1];
    if escaped != value {
        log.private_values.push(escaped.to_owned());
    }
    if let Some((scheme, token)) = value.split_once(' ')
        && (scheme.eq_ignore_ascii_case("bearer") || scheme.eq_ignore_ascii_case("basic"))
        && !token.trim().is_empty()
    {
        log.private_values.push(token.trim().to_owned());
    }
    log.private_values.push(value);
}

fn sanitize_error(ctx: &HttpCtx, message: &str) -> String {
    let mut message = message.to_owned();
    if let Some(log) = ctx.shared.get::<LogFields>() {
        log.redact(&mut message);
    }
    message
}

fn sanitize_error_payload(
    ctx: &HttpCtx,
    headers: &mut http::HeaderMap,
    content: &mut bytes::Bytes,
) {
    let Some(log) = ctx
        .shared
        .get::<LogFields>()
        .filter(|v| !v.private_values.is_empty())
    else {
        return;
    };
    let contains_secret = |bytes: &[u8]| {
        log.private_values.iter().any(|secret| {
            !secret.is_empty()
                && bytes
                    .windows(secret.len())
                    .any(|part| part == secret.as_bytes())
        })
    };
    for value in headers.values_mut() {
        if let Ok(text) = value.to_str() {
            let mut redacted = text.to_owned();
            if log.redact(&mut redacted)
                && let Ok(replacement) = http::HeaderValue::from_str(&redacted)
            {
                *value = replacement;
            }
        } else if contains_secret(value.as_bytes()) {
            *value = http::HeaderValue::from_static("REDACTED");
        }
    }
    if let Ok(text) = std::str::from_utf8(content) {
        let mut body = Value::from(text);
        if log.redact_value(&mut body)
            && let Value::String(body) = body
        {
            *content = bytes::Bytes::from(body);
        }
    } else if contains_secret(content) {
        *content = bytes::Bytes::new();
    }
}

fn redact_auth(ctx: &mut HttpCtx, auth: &schema::Auth) {
    if auth.header.is_none()
        && auth.parameter.is_none()
        && auth.aws_access_key_id.is_none()
        && auth.aws_secret_access_key.is_none()
    {
        return;
    }
    let mut secrets = Vec::new();
    if let Some((name, value)) = &auth.header {
        secrets.push(String::from_utf8_lossy(value.as_bytes()).into_owned());
        for headers in [&ctx.request.headers, &ctx.upstream.headers] {
            secrets.extend(
                headers
                    .get_all(name)
                    .iter()
                    .map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned()),
            );
        }
        log_fields(ctx).private_headers.push(name.clone());
    }
    if let Some((name, value, location)) = &auth.parameter {
        if location == "query" {
            for query in [&ctx.request.raw_query, &ctx.upstream.raw_query] {
                let query = query.as_deref().unwrap_or_default();
                secrets.extend(
                    form_urlencoded::parse(query.as_bytes())
                        .filter(|(key, _)| key == name.as_str())
                        .map(|(_, value)| value.into_owned()),
                );
            }
            log_fields(ctx).private_query.push(name.clone());
        } else if let Some(body) = ctx.upstream.buffered_body() {
            if ctx
                .request
                .get_header("content-type")
                .is_some_and(|mime| mime.starts_with("application/x-www-form-urlencoded"))
            {
                secrets.extend(
                    form_urlencoded::parse(body)
                        .filter(|(key, _)| key == name.as_str())
                        .map(|(_, value)| value.into_owned()),
                );
            } else if let Ok(body) = serde_json::from_slice::<Value>(body)
                && let Some(value) = body[name].as_str()
            {
                secrets.push(value.to_owned());
            }
        }
        secrets.push(value.clone());
    }
    secrets.extend(auth.aws_access_key_id.iter().cloned());
    secrets.extend(auth.aws_secret_access_key.iter().cloned());
    for value in secrets {
        protect_text(log_fields(ctx), value);
    }
}

fn redact_signed_headers(ctx: &mut HttpCtx, headers: &http::HeaderMap) {
    let mut private = headers
        .iter()
        .filter(|(name, value)| value.is_sensitive() || name.as_str() == "x-amz-security-token")
        .peekable();
    if private.peek().is_none() {
        return;
    }
    let log = log_fields(ctx);
    for (name, value) in private {
        log.private_headers.push(name.clone());
        if let Ok(value) = value.to_str() {
            protect_text(log, value.to_owned());
            if let Some((id, _)) = value
                .strip_prefix("AWS4-HMAC-SHA256 Credential=")
                .and_then(|v| v.split_once('/'))
            {
                protect_text(log, id.to_owned());
            }
        }
    }
}

#[cfg(test)]
mod tests;
