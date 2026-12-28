use std::time::Instant;

use async_trait::async_trait;
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Request, StatusCode, Uri, header};
use kyorux_pdk::{
    ConfigError, Flow, HttpCtx, LocalBody, LocalResponse, PdkResult, PluginInstance,
    client::{ClientError, HttpClient, HttpProxy},
    schema::ConfigReader,
};
use pcre2::bytes::Regex;
use serde_json::{Value, json};

use super::{
    ai_error,
    cloud::Identity,
    drivers, log_field,
    proxy::RequestTransformed,
    redact_auth, redact_signed_headers, sanitize_error, sanitize_error_payload,
    schema::{self, Llm, Provider, Route},
    transport, truthy,
};

/// Router-selected Service coordinates for the response transformer's subrequest.
#[derive(Clone)]
pub struct RoutedService {
    pub uri: Uri,
    pub headers: HeaderMap,
}

pub(super) struct Options {
    llm: Llm,
    prompt: String,
    extract: Option<Result<Regex, pcre2::Error>>,
    http_proxy: Option<HttpProxy>,
    https_proxy: Option<HttpProxy>,
    timeout: u64,
    verify: bool,
    instructions: bool,
    limit: i64,
}

impl Options {
    pub(super) fn parse(reader: &mut ConfigReader<'_>, raw: &Value, response: bool) -> Self {
        let llm = schema::record(reader, "llm", true, |r, v| {
            let llm = Llm::parse(r, v);
            if llm.route != Route::Chat {
                r.error(
                    "route_type",
                    "'config.llm.route_type' must be 'llm/v1/chat' for AI transformer plugins",
                );
            }
            llm
        })
        .unwrap_or_else(|| Llm::parse(&mut ConfigReader::new(&Value::Null), &Value::Null));
        Self {
            llm,
            prompt: schema::string(reader, "prompt", true).unwrap_or_default(),
            extract: schema::string(reader, "transformation_extract_pattern", false).map(|p| {
                pcre2::bytes::RegexBuilder::new()
                    .caseless(true)
                    .multi_line(true)
                    .jit_if_available(true)
                    .build(&p)
            }),
            http_proxy: schema::proxy(reader, raw, "http_proxy_host", "http_proxy_port"),
            https_proxy: schema::proxy(reader, raw, "https_proxy_host", "https_proxy_port"),
            timeout: schema::integer(reader, "http_timeout")
                .unwrap_or(60_000)
                .max(0) as u64,
            verify: reader.bool("https_verify", Some(true)).unwrap_or(true),
            instructions: response
                && reader
                    .bool("parse_llm_response_json_instructions", Some(false))
                    .unwrap_or(false),
            limit: schema::limit(reader),
        }
    }

    fn forward_proxy(&self, uri: &Uri) -> Option<&HttpProxy> {
        if uri.scheme_str() == Some("https") {
            self.https_proxy.as_ref()
        } else {
            self.http_proxy.as_ref()
        }
    }
}

pub(super) struct Transformer {
    options: Options,
    client: HttpClient,
    identity: Identity,
    response: bool,
    name: &'static str,
    id: String,
}

impl Transformer {
    pub(super) fn new(
        options: Options,
        response: bool,
        name: &'static str,
        id: &str,
    ) -> Result<Self, Vec<ConfigError>> {
        let client = schema::client(options.timeout, options.verify)?;
        let identity = Identity::build(&options.llm, options.timeout)?;
        Ok(Self {
            options,
            client,
            identity,
            response,
            name,
            id: id.into(),
        })
    }

    async fn introspect(&self, ctx: &mut HttpCtx, input: Option<Bytes>) -> Result<Bytes, String> {
        let llm = &self.options.llm;
        let model = &llm.model;
        let input = input.map(|bytes| String::from_utf8_lossy(&bytes).into_owned());
        let mut user = json!({"role": "user"});
        if let Some(input) = input {
            user["content"] = Value::from(input);
        }
        let messages = if model.provider == Provider::Bedrock
            && model
                .name
                .as_deref()
                .is_some_and(drivers::native::bedrock_without_system)
        {
            json!([{"role": "user", "content": self.options.prompt},
                   {"role": "assistant", "content": "What is the message?"}, user])
        } else {
            json!([{"role": "system", "content": self.options.prompt}, user])
        };
        let mut body = drivers::to_provider(
            json!({"messages": messages, "stream": false}),
            model,
            Route::Chat,
        )?;
        transport::body_auth(&llm.auth, &mut body);
        let url = transport::endpoint(model, Route::Chat, false, &self.identity, None)
            .ok_or("failed to introspect request with AI service: invalid upstream URL")?;
        let query = transport::query(
            &llm.auth,
            model,
            url.query(),
            !model.options["upstream_url"].is_null(),
            true,
        );
        let target = query.as_ref().map_or_else(
            || url.path().to_owned(),
            |query| format!("{}?{query}", url.path()),
        );
        let uri = transport::absolute_uri(&url, &target, None)
            .ok_or("failed to introspect request with AI service: invalid upstream URL")?;
        let proxy = self.options.forward_proxy(&uri);
        let mut request = Request::post(uri)
            .header(header::ACCEPT, "application/json")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Bytes::from(body.to_string()))
            .map_err(|_| "failed to introspect request with AI service")?;
        transport::apply_headers(&llm.auth, model, request.headers_mut(), true);
        let start = Instant::now();
        self.identity
            .apply(&mut request, model, proxy)
            .await
            .ok_or("failed to introspect request with AI service: authentication failed")?;
        redact_signed_headers(ctx, request.headers());
        let response = self.client.request_with_proxy(request, proxy).await.map_err(|error| {
            format!("failed to introspect request with AI service: request to ai service failed: {}", http_error(&error))
        })?;
        let (head, mut body) = response.into_parts();
        if head.status.as_u16() > 299 {
            return Err(format!(
                "failed to introspect request with AI service: status code {}",
                head.status.as_u16()
            ));
        }
        if head
            .headers
            .get(header::CONTENT_ENCODING)
            .is_some_and(|v| v == "gzip")
        {
            body = transport::inflate(&body).unwrap_or_default();
        }
        if model.provider == Provider::Gemini
            && serde_json::from_slice::<Value>(&body)
                .ok()
                .is_some_and(|v| v["candidates"][0]["finishReason"] == "SAFETY")
        {
            return Err("failed to convert AI response to Kong format: transformation failed from type gemini://llm/v1/chat: transformation generation candidate breached Gemini content safety".into());
        }
        let body = drivers::from_provider(body, model, Route::Chat)
            .map_err(|error| format!("failed to convert AI response to Kong format: {error}"))?;
        let value: Value =
            serde_json::from_slice(&body).map_err(|_| "failed to convert AI response to JSON")?;
        self.analytics(ctx, &body, &value, start);
        let content = value["choices"][0]["message"]["content"]
            .as_str()
            .ok_or("no 'choices' in upstream AI service response")?;
        let content = if let Some(extract) = &self.options.extract {
            extract
                .as_ref()
                .map_err(|_| "failed regex matching ai response: invalid regular expression")?
                .find(content.as_bytes())
                .map_err(|_| "failed regex matching ai response: regex execution failed")?
                .ok_or("AI response did not match specified regular expression")?
                .as_bytes()
        } else {
            content.as_bytes()
        };
        Ok(Bytes::copy_from_slice(content))
    }

    async fn upstream(&self, ctx: &HttpCtx, body: Bytes) -> Result<http::Response<Bytes>, String> {
        let service = ctx
            .shared
            .get::<RoutedService>()
            .ok_or("failed to connect to upstream: no Service found with those values")?;
        let proxy = self.options.forward_proxy(&service.uri);
        let mut headers = service.headers.clone();
        headers.remove(header::CONTENT_LENGTH);
        headers.remove("proxy-connection");
        // Ingress has already applied Connection to client-supplied headers.
        headers.remove(header::CONNECTION);
        let request = transport::upstream_request(
            ctx.upstream.method.clone(),
            service.uri.clone(),
            headers,
            body,
        );
        self.client
            .request_with_proxy(request, proxy)
            .await
            .map_err(|error| {
                let prefix = match error {
                    ClientError::Connect | ClientError::Tls => "failed to connect to upstream",
                    _ => "subrequest failed",
                };
                format!("{prefix}: {}", http_error(&error))
            })
    }

    fn analytics(&self, ctx: &mut HttpCtx, body: &Bytes, value: &Value, start: Instant) {
        let llm = &self.options.llm;
        if llm.log_payloads {
            if let Some(request) = ctx.upstream.buffered_body() {
                let request = String::from_utf8_lossy(request).into_owned();
                log_field(
                    ctx,
                    &[self.name, "payload", "request"],
                    Value::from(request),
                );
            }
            log_field(
                ctx,
                &[self.name, "payload", "response"],
                Value::from(String::from_utf8_lossy(body).into_owned()),
            );
        }
        if !llm.log_statistics {
            return;
        }
        let elapsed = start.elapsed().as_millis() as u64;
        let mut meta = json!({
            "plugin_id": self.id, "provider_name": llm.model.provider.name(),
            "request_model": "UNSPECIFIED", "llm_latency": elapsed,
        });
        if let Some(response_model) = value["model"].as_str().or(llm.model.name.as_deref()) {
            meta["response_model"] = Value::from(response_model);
        }
        let stats = &value["usage"];
        let mut usage = drivers::fields(
            stats,
            &[
                ("prompt_tokens", "prompt_tokens"),
                ("completion_tokens", "completion_tokens"),
                ("total_tokens", "total_tokens"),
            ],
        );
        if let Some(completion) = stats["completion_tokens"].as_u64() {
            usage["time_per_token"] = Value::from(elapsed.checked_div(completion).unwrap_or(0));
            if let Some(prompt) = stats["prompt_tokens"].as_u64()
                && let Some(input) = llm.model.options["input_cost"].as_f64()
                && let Some(output) = llm.model.options["output_cost"].as_f64()
            {
                usage["cost"] =
                    Value::from((prompt as f64 * input + completion as f64 * output) / 1_000_000.0);
            }
        }
        log_field(ctx, &[self.name, "meta"], meta);
        log_field(ctx, &[self.name, "usage"], usage);
        log_field(ctx, &[self.name, "cache"], json!({}));
    }
}

#[async_trait]
impl PluginInstance for Transformer {
    fn needs_request_body(&self) -> bool {
        true
    }

    async fn access(&self, ctx: &mut HttpCtx) -> PdkResult<Flow> {
        redact_auth(ctx, &self.options.llm.auth);
        if !self.identity.available() {
            return Ok(Flow::Exit(
                LocalResponse::new(StatusCode::INTERNAL_SERVER_ERROR)
                    .with_body("LLM request failed before proxying"),
            ));
        }
        let input = match ctx.get_raw_body(Some(self.options.limit)) {
            Ok(body) => Some(body.clone()),
            Err(error) if self.response => {
                return Ok(Flow::Exit(LocalResponse::message(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    &error.to_string(),
                )));
            }
            Err(_) => None,
        };
        if !self.response {
            return Ok(match self.introspect(ctx, input).await {
                Ok(body) => {
                    ctx.upstream.set_raw_body(body);
                    ctx.shared.insert(RequestTransformed);
                    Flow::Continue
                }
                Err(error) => ai_error(StatusCode::BAD_REQUEST, &sanitize_error(ctx, &error)),
            });
        }
        let (mut parts, mut body) = match self.upstream(ctx, input.unwrap_or_default()).await {
            Ok(response) => response.into_parts(),
            Err(error) => {
                return Ok(ai_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &sanitize_error(ctx, &error),
                ));
            }
        };
        if parts
            .headers
            .get(header::CONTENT_ENCODING)
            .is_some_and(|v| v == "gzip")
        {
            body = transport::inflate(&body).unwrap_or_default();
        }
        let body = match self.introspect(ctx, Some(body)).await {
            Ok(body) => body,
            Err(error) => {
                return Ok(ai_error(
                    StatusCode::BAD_REQUEST,
                    &sanitize_error(ctx, &error),
                ));
            }
        };
        transport::strip_hop_headers(&mut parts.headers);
        parts.headers.remove(header::CONTENT_ENCODING);
        parts.headers.remove(header::CONTENT_LENGTH);
        let mut result = if self.options.instructions {
            match instructions(body, parts.headers) {
                Ok(response) => response,
                Err(error) => {
                    return Ok(ai_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &format!(
                            "failed to parse JSON response instructions from AI backend: {error}"
                        ),
                    ));
                }
            }
        } else {
            LocalResponse {
                status: parts.status,
                headers: parts.headers,
                body: LocalBody::Bytes(body),
            }
        };
        if (result.status.is_client_error() || result.status.is_server_error())
            && let LocalBody::Bytes(body) = &mut result.body
        {
            sanitize_error_payload(ctx, &mut result.headers, body);
        }
        Ok(Flow::Exit(result))
    }
}

// Lua CJSON accepts literal control bytes inside strings. In particular,
// the Kong transformer fixture contains literal line feeds in its XML body.
fn decode_instructions(body: &[u8]) -> serde_json::Result<Value> {
    serde_json::from_slice(body).or_else(|original| {
        let mut quoted = false;
        let mut escaped = false;
        let mut repaired = Vec::with_capacity(body.len());
        for &byte in body {
            if escaped {
                escaped = false;
            } else if quoted && byte < b' ' {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                repaired.extend_from_slice(&[
                    b'\\',
                    b'u',
                    b'0',
                    b'0',
                    HEX[(byte >> 4) as usize],
                    HEX[(byte & 15) as usize],
                ]);
                continue;
            } else if byte == b'"' {
                quoted = !quoted;
            } else if quoted && byte == b'\\' {
                escaped = true;
            }
            repaired.push(byte);
        }
        if repaired.len() == body.len() {
            return Err(original);
        }
        serde_json::from_slice(&repaired)
    })
}

fn instructions(body: Bytes, mut headers: HeaderMap) -> Result<LocalResponse, &'static str> {
    let value = decode_instructions(&body)
        .map_err(|_| "Expected value but found invalid token at character 1")?;
    if !value.is_object() && !value.is_array() {
        return Err("input not table or string");
    }
    let status = if truthy(&value["status"]) {
        let number = value["status"]
            .as_u64()
            .and_then(|n| u16::try_from(n).ok())
            .ok_or("invalid status")?;
        StatusCode::from_u16(number).map_err(|_| "invalid status")?
    } else {
        StatusCode::OK
    };
    if let Some(new_headers) = value["headers"].as_object() {
        for (key, value) in new_headers {
            let name = HeaderName::from_bytes(key.as_bytes()).map_err(|_| "invalid header name")?;
            headers.remove(&name);
            for item in value
                .as_array()
                .map_or(std::slice::from_ref(value), Vec::as_slice)
            {
                let item = item
                    .as_str()
                    .map_or_else(|| item.to_string(), str::to_owned);
                let value = HeaderValue::from_str(&item).map_err(|_| "invalid header value")?;
                headers.append(&name, value);
            }
        }
    }
    transport::strip_hop_headers(&mut headers);
    let output = if truthy(&value["body"]) {
        &value["body"]
    } else {
        &value
    };
    let body = if let Some(text) = output.as_str() {
        Bytes::copy_from_slice(text.as_bytes())
    } else {
        headers
            .entry(header::CONTENT_TYPE)
            .or_insert(HeaderValue::from_static("application/json; charset=utf-8"));
        Bytes::from(output.to_string())
    };
    Ok(LocalResponse {
        status,
        headers,
        body: LocalBody::Bytes(body),
    })
}

fn http_error(error: &ClientError) -> &'static str {
    match error {
        ClientError::Timeout => "timeout",
        ClientError::Connect => "connection failed",
        ClientError::Tls => "TLS verification or handshake failed",
        _ => "HTTP request failed",
    }
}
