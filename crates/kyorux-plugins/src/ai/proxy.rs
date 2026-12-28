use super::{sanitize_error, sanitize_error_payload};
use std::{sync::Arc, time::Instant};

use async_trait::async_trait;
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, StatusCode, Uri, header};
use kyorux_pdk::{
    ConfigError, Flow, HttpCtx, LocalResponse, PdkResult, PluginInstance,
    client::{ClientError, HttpClient},
    schema::ConfigReader,
};
use serde_json::{Value, json};

use super::{
    ai_error,
    cloud::Identity,
    drivers, error_response, log_field, prompt, redact_auth, redact_signed_headers,
    schema::{self, Llm, Model, Provider, Route},
    stream::Stream,
    transport, truthy,
};

pub(super) struct Options {
    llm: Llm,
    streaming: String,
    format: String,
    model_header: bool,
    limit: i64,
}

impl Options {
    pub(super) fn parse(reader: &mut ConfigReader<'_>, value: &Value) -> Self {
        let llm = Llm::parse(reader, value);
        let format = schema::choice(reader, "llm_format", schema::FORMATS, Some("openai")).unwrap();
        if format != "openai" {
            if llm.route != Route::Chat {
                reader.error("route_type", "native provider options in llm_format can only be used with the 'llm/v1/chat' route_type");
            }
            if llm.model.provider.name() != format {
                reader.error("model.provider", format!("native llm_format '{format}' can only be used with the '{format}' model.provider"));
            }
        }
        Self {
            llm,
            format,
            model_header: reader.bool("model_name_header", Some(true)).unwrap_or(true),
            streaming: schema::choice(
                reader,
                "response_streaming",
                &["allow", "deny", "always"],
                Some("allow"),
            )
            .unwrap(),
            limit: schema::limit(reader),
        }
    }
}

struct Config {
    options: Options,
    identity: Identity,
    id: String,
}

pub(super) struct AiProxy(Arc<Config>);

impl AiProxy {
    pub(super) fn new(options: Options, id: &str) -> Result<Self, Vec<ConfigError>> {
        let identity = Identity::build(&options.llm, 60_000)?;
        Ok(Self(Arc::new(Config {
            options,
            identity,
            id: id.into(),
        })))
    }
}

/// Provider target for streamed responses, served by the regular proxy.
#[derive(Clone)]
pub struct StreamTarget(pub Uri);

/// A prepared provider request whose complete response is needed before headers.
#[derive(Clone)]
pub struct BufferedProxy {
    pub target: Uri,
    config: Arc<Config>,
    model: Model,
    start: Instant,
    prompt_tokens: u64,
    request_payload: Option<Bytes>,
    skip_normalization: bool,
}

#[derive(Clone)]
pub(super) struct RequestTransformed;

#[async_trait]
impl PluginInstance for AiProxy {
    fn needs_request_body(&self) -> bool {
        true
    }

    async fn access(&self, ctx: &mut HttpCtx) -> PdkResult<Flow> {
        let config = &self.0;
        let options = &config.options;
        let llm = &options.llm;
        redact_auth(ctx, &llm.auth);
        let mut model = match transport::resolve_model(&llm.model, ctx) {
            Ok(model) => model,
            Err(error) => {
                return Ok(ai_error(
                    StatusCode::BAD_REQUEST,
                    &sanitize_error(ctx, &error),
                ));
            }
        };
        let body = prompt::parsed(ctx, options.limit, &options.format).await;
        let multipart = body.is_none()
            && ctx
                .request
                .get_header("content-type")
                .is_some_and(|ct| ct.contains("multipart/form-data"));
        let Some(mut body) = body.or_else(|| multipart.then(|| json!({}))) else {
            return Ok(ai_error(
                StatusCode::BAD_REQUEST,
                "content-type header does not match request body, or bad JSON formatting",
            ));
        };
        let start = Instant::now();
        if options.format != "openai" {
            let (native_model, stream) = drivers::native_coordinates(ctx, &options.format);
            drivers::put(&mut body, "model", &json!(native_model));
            body["stream"] = Value::Bool(stream);
        }
        if let Err(error) = validate(&mut model, &body, llm.route, multipart) {
            return Ok(ai_error(
                StatusCode::BAD_REQUEST,
                &sanitize_error(ctx, &error),
            ));
        }
        let stream = truthy(&body["stream"]) || options.streaming == "always";
        if stream && options.streaming == "deny" {
            return Ok(ai_error(
                StatusCode::BAD_REQUEST,
                "response streaming is not enabled for this LLM",
            ));
        }
        if stream && body.is_object() {
            body["stream"] = Value::Bool(true);
        }

        let Some(endpoint) = transport::endpoint(
            &model,
            llm.route,
            stream,
            &config.identity,
            Some(&ctx.request.path),
        ) else {
            return Ok(
                if model.provider == Provider::HuggingFace
                    && model.options["upstream_url"].is_null()
                {
                    ai_error(StatusCode::BAD_REQUEST, "invalid Hugging Face model name")
                } else if config.identity.available() {
                    Flow::Exit(LocalResponse::new(StatusCode::INTERNAL_SERVER_ERROR))
                } else {
                    ai_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "LLM request failed before proxying",
                    )
                },
            );
        };
        let query = transport::query(
            &llm.auth,
            &model,
            ctx.upstream.raw_query.as_deref(),
            false,
            false,
        );
        let path = format!("/{}", endpoint.path().trim_start_matches('/'));
        let target = query
            .as_ref()
            .map_or_else(|| path.clone(), |query| format!("{path}?{query}"));
        let Some(uri) = transport::absolute_uri(&endpoint, &target, Some(&model)) else {
            return Ok(Flow::Exit(LocalResponse::new(
                StatusCode::INTERNAL_SERVER_ERROR,
            )));
        };
        let Some(prompt_tokens) = estimate(&body, stream, model.provider) else {
            return Ok(Flow::Exit(LocalResponse::new(
                StatusCode::INTERNAL_SERVER_ERROR,
            )));
        };
        if llm.route != Route::Preserve && !multipart && options.format == "openai" {
            let same_body = matches!(
                model.provider,
                Provider::OpenAi | Provider::Azure | Provider::Cohere | Provider::HuggingFace
            ) || (matches!(model.provider, Provider::Llama2 | Provider::Mistral)
                && drivers::format(&model) == "openai");
            let translated = drivers::to_provider(body, &model, llm.route);
            match translated {
                Ok(mut body) => {
                    // These drivers return the request table that the Lua
                    // filter updates after invoking the driver.
                    if same_body {
                        transport::body_auth(&llm.auth, &mut body);
                    }
                    ctx.upstream.set_body(&body, Some("application/json"))?;
                }
                Err(error) => {
                    return Ok(ai_error(
                        StatusCode::BAD_REQUEST,
                        &sanitize_error(ctx, &error),
                    ));
                }
            }
        }
        ctx.upstream.path = Some(path.into_bytes());
        ctx.upstream.raw_query = query;
        ctx.upstream.host = endpoint.host_str().and_then(|host| host.parse().ok());
        transport::apply_headers(&llm.auth, &model, &mut ctx.upstream.headers, false);
        let mut request = transport::upstream_request(
            ctx.upstream.method.clone(),
            uri.clone(),
            ctx.upstream.headers.clone(),
            ctx.upstream.buffered_body().cloned().unwrap_or_default(),
        );
        if config
            .identity
            .apply(&mut request, &model, None)
            .await
            .is_none()
        {
            return Ok(ai_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "LLM request failed before proxying",
            ));
        }
        redact_signed_headers(ctx, request.headers());
        for name in [
            header::AUTHORIZATION,
            header::HeaderName::from_static("x-amz-date"),
            header::HeaderName::from_static("x-amz-security-token"),
        ] {
            if let Some(value) = request.headers().get(&name) {
                ctx.upstream.headers.insert(name, value.clone());
            }
        }
        if model.provider == Provider::Bedrock {
            ctx.upstream.host = request.headers().get(header::HOST).cloned();
        } else if let Some((name, value)) = &llm.auth.header
            && name == header::HOST
            && (!llm.auth.allow_override || model.provider == Provider::HuggingFace)
        {
            ctx.upstream.host = Some(value.clone());
        }
        let skip_normalization = ctx.shared.get::<RequestTransformed>().is_some();
        let prepared = BufferedProxy {
            target: uri.clone(),
            config: config.clone(),
            model,
            start,
            prompt_tokens,
            request_payload: if llm.log_statistics && llm.log_payloads {
                ctx.get_raw_body(None).ok().cloned()
            } else {
                None
            },
            skip_normalization,
        };
        if stream {
            ctx.shared.insert(StreamTarget(uri));
            ctx.shared.insert(Stream::new(prepared));
        } else {
            ctx.shared.insert(prepared);
        }
        Ok(Flow::Continue)
    }

    fn needs_service_response_headers(&self) -> bool {
        true
    }

    fn header_filter(&self, ctx: &mut HttpCtx) -> PdkResult<()> {
        if let Some(mut stream) = ctx.shared.remove::<Stream>() {
            stream.headers(ctx);
            ctx.shared.insert(stream);
        }
        Ok(())
    }

    fn body_filter(&self, ctx: &mut HttpCtx, chunk: &[u8], end: bool) -> PdkResult<()> {
        if let Some(mut stream) = ctx.shared.remove::<Stream>() {
            stream.chunk(ctx, chunk, end);
            ctx.shared.insert(stream);
        }
        Ok(())
    }
}

fn validate(model: &mut Model, body: &Value, route: Route, multipart: bool) -> Result<(), String> {
    let chat = body["messages"].as_array().is_some_and(|m| !m.is_empty());
    let completion = body["prompt"].is_string();
    if route != Route::Preserve && !chat && !completion && !multipart {
        return Err("request body doesn't contain valid prompts".into());
    }
    let request_model = body["model"].as_str();
    if model.name.is_none() {
        model.name = request_model.map(str::to_owned);
    }
    if let Some(request_model) = request_model.filter(|s| !s.is_empty())
        && Some(request_model) != model.name.as_deref()
    {
        return Err(format!(
            "cannot use own model - must be: {}",
            model.name.as_deref().unwrap_or_default()
        ));
    }
    if model.name.is_none() && route != Route::Preserve {
        return Err("model parameter not found in request, nor in gateway configuration".into());
    }
    if route == Route::Preserve || multipart {
        return Ok(());
    }
    let actual = match (chat, completion) {
        (true, false) => Route::Chat,
        (false, true) => Route::Completions,
        (true, true) => return Err("request matches multiple LLM request formats".into()),
        _ => return Err("request format not recognised".into()),
    };
    if actual != route {
        return Err(format!(
            "[{}] message format is not compatible with [{}] route type",
            actual.name(),
            route.name()
        ));
    }
    Ok(())
}

fn estimate(body: &Value, stream: bool, provider: Provider) -> Option<u64> {
    if matches!(
        provider,
        Provider::Cohere
            | Provider::Llama2
            | Provider::Anthropic
            | Provider::Gemini
            | Provider::Bedrock
    ) {
        return Some(0);
    }
    fn words(value: &Value) -> usize {
        if let Some(text) = value.as_str() {
            return text.split_ascii_whitespace().count();
        }
        drivers::array(value)
            .iter()
            .filter(|part| part["type"] == "text")
            .filter_map(|part| part["text"].as_str())
            .map(|text| text.split_ascii_whitespace().count())
            .sum()
    }

    let factor = if stream { 1.8 } else { 1.0 };
    let count = if truthy(&body["choices"]) {
        drivers::array(&body["choices"])
            .iter()
            .map(|choice| words(choice["message"].get("content").unwrap_or(&choice["text"])))
            .sum::<usize>() as f64
            * factor
    } else if truthy(&body["messages"]) {
        drivers::array(&body["messages"])
            .iter()
            .map(|message| words(&message["content"]))
            .sum::<usize>() as f64
            * factor
    } else {
        match &body["prompt"] {
            Value::Null | Value::Bool(false) => 0.0,
            Value::String(prompt) => prompt.split_ascii_whitespace().count() as f64 * factor,
            Value::Object(_) => 0.0,
            Value::Array(values) => values.iter().try_fold(0.0, |count, value| {
                let tokens = match value {
                    Value::String(text) => text.split_ascii_whitespace().count() as f64 * factor,
                    Value::Number(_) => 1.0,
                    Value::Object(_) => 0.0,
                    Value::Array(tokens) if tokens.iter().all(Value::is_number) => {
                        tokens.len() as f64
                    }
                    _ => return None,
                };
                Some(count + tokens)
            })?,
            _ => return None,
        }
    };
    Some(count.round() as u64)
}

impl BufferedProxy {
    pub async fn send(
        &self,
        client: &HttpClient,
        ctx: &mut HttpCtx,
        target: Uri,
        headers: HeaderMap,
    ) -> Result<(LocalResponse, StatusCode), ClientError> {
        let request = transport::upstream_request(
            ctx.upstream.method.clone(),
            target,
            headers,
            ctx.upstream.buffered_body().cloned().unwrap_or_default(),
        );
        let response = client.request(request).await?;
        let (mut parts, mut body) = response.into_parts();
        let upstream_status = parts.status;
        ctx.service_response_headers.clone_from(&parts.headers);
        transport::strip_hop_headers(&mut parts.headers);
        if parts
            .headers
            .get(header::CONTENT_ENCODING)
            .is_some_and(|v| v == "gzip")
        {
            body = transport::inflate(&body).unwrap_or_default();
        }
        parts.headers.remove(header::CONTENT_ENCODING);
        let options = &self.config.options;
        let normalized = parts.status == StatusCode::OK && !self.skip_normalization;
        let usage = self.response_usage(&body);
        if normalized {
            if let Some(value) = self.model_header(ctx) {
                parts.headers.insert("x-kong-llm-model", value);
            }
            if options.llm.route != Route::Preserve {
                if matches!(
                    self.model.provider,
                    Provider::OpenAi
                        | Provider::Azure
                        | Provider::Mistral
                        | Provider::Gemini
                        | Provider::Bedrock
                ) {
                    parts.headers.remove(header::SET_COOKIE);
                }
                if options.format == "openai" {
                    match drivers::from_provider(body, &self.model, options.llm.route) {
                        Ok(translated) => body = translated,
                        Err(error) => {
                            parts.status = StatusCode::INTERNAL_SERVER_ERROR;
                            body = Bytes::from(json!({"error": {"message": error}}).to_string());
                        }
                    }
                }
            }
        }
        if parts.status.is_client_error() || parts.status.is_server_error() {
            sanitize_error_payload(ctx, &mut parts.headers, &mut body);
        }
        self.analytics(
            ctx,
            Some(&body),
            usage,
            normalized && self.route() != Route::Preserve,
            self.elapsed_ms(),
        );
        if accepts_gzip(ctx)
            && let Some(encoded) = transport::deflate(&body)
        {
            body = encoded;
            parts
                .headers
                .insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        }
        Ok((
            LocalResponse {
                status: parts.status,
                headers: parts.headers,
                body: kyorux_pdk::LocalBody::Bytes(body),
            },
            upstream_status,
        ))
    }

    pub(super) fn model_header(&self, ctx: &HttpCtx) -> Option<HeaderValue> {
        if self.config.options.model_header || ctx.request.headers.contains_key("kong-debug") {
            let model = self.model.name.as_deref()?;
            return format!("{}/{model}", self.model.provider.name())
                .parse()
                .ok();
        }
        None
    }

    pub(super) fn provider(&self) -> Provider {
        self.model.provider
    }
    pub(super) fn model(&self) -> &Model {
        &self.model
    }
    pub(super) fn route(&self) -> Route {
        self.config.options.llm.route
    }
    pub(super) fn native(&self) -> bool {
        self.config.options.format != "openai"
    }
    pub(super) fn skip(&self) -> bool {
        self.skip_normalization
    }
    pub(super) fn log_payloads(&self) -> bool {
        self.config.options.llm.log_payloads
    }
    pub(super) fn log_statistics(&self) -> bool {
        self.config.options.llm.log_statistics
    }

    fn response_usage(&self, body: &Bytes) -> (Option<u64>, Option<u64>) {
        if !self.log_statistics() {
            return (None, None);
        }
        let body = serde_json::from_slice::<Value>(body).unwrap_or_default();
        if self.native() {
            let (usage, prompt, completion) = if self.provider() == Provider::Bedrock {
                (&body["usage"], "inputTokens", "outputTokens")
            } else {
                (
                    &body["usageMetadata"],
                    "promptTokenCount",
                    "candidatesTokenCount",
                )
            };
            (usage[prompt].as_u64(), usage[completion].as_u64())
        } else {
            (
                body["usage"]["prompt_tokens"].as_u64(),
                body["usage"]["completion_tokens"].as_u64(),
            )
        }
    }

    pub(super) fn estimated_prompt_tokens(&self) -> u64 {
        self.prompt_tokens
    }

    pub(super) fn elapsed_ms(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }

    pub(super) fn analytics(
        &self,
        ctx: &mut HttpCtx,
        response: Option<&Bytes>,
        upstream_usage: (Option<u64>, Option<u64>),
        record_cost: bool,
        elapsed: u64,
    ) {
        if !self.log_statistics() {
            return;
        }
        let model = &self.model;
        let body = response
            .and_then(|response| serde_json::from_slice::<Value>(response).ok())
            .unwrap_or_default();
        let request_model = model.name.as_deref().unwrap_or("UNSPECIFIED");
        let prompt = body["usage"]["prompt_tokens"]
            .as_u64()
            .or(upstream_usage.0)
            .unwrap_or(self.prompt_tokens);
        let completion = body["usage"]["completion_tokens"]
            .as_u64()
            .or(upstream_usage.1)
            .unwrap_or(0);
        let response_model = match (self.native(), self.provider()) {
            (true, Provider::Bedrock) => None,
            (true, _) => body["modelVersion"].as_str(),
            (false, _) => body["model"].as_str(),
        }
        .unwrap_or(request_model);
        let mut meta = json!({
            "plugin_id": self.config.id, "provider_name": model.provider.name(),
            "request_model": request_model, "response_model": response_model, "llm_latency": elapsed,
        });
        if model.provider == Provider::Azure {
            for (from, to) in [
                ("azure_instance", "azure_instance_id"),
                ("azure_deployment_id", "azure_deployment_id"),
                ("azure_api_version", "azure_api_version"),
            ] {
                drivers::put(&mut meta, to, &model.options[from]);
            }
        }
        log_field(ctx, &["proxy", "meta"], meta);
        let cost = model.options["input_cost"]
            .as_f64()
            .zip(model.options["output_cost"].as_f64())
            .filter(|_| record_cost)
            .map_or(0.0, |(input, output)| {
                (prompt as f64 * input + completion as f64 * output) / 1_000_000.0
            });
        log_field(
            ctx,
            &["proxy", "usage"],
            json!({
                "time_per_token": if completion > 0 { elapsed as f64 / completion as f64 } else { 0.0 },
                "prompt_tokens": prompt, "completion_tokens": completion,
                "total_tokens": prompt.saturating_add(completion), "cost": cost,
            }),
        );
        if self.log_payloads() {
            if let Some(request) = &self.request_payload {
                log_field(
                    ctx,
                    &["proxy", "payload", "request"],
                    Value::from(String::from_utf8_lossy(request).into_owned()),
                );
            }
            if let Some(response) = response {
                log_field(
                    ctx,
                    &["proxy", "payload", "response"],
                    Value::from(String::from_utf8_lossy(response).into_owned()),
                );
            }
        }
    }
}

pub(super) fn accepts_gzip(ctx: &HttpCtx) -> bool {
    ctx.request.get_header("accept-encoding").is_some_and(|v| {
        v.split(|c: char| !c.is_ascii_alphabetic())
            .any(|p| p == "gzip")
    })
}

pub fn transport_error(error: ClientError) -> LocalResponse {
    match error {
        ClientError::Timeout => LocalResponse::error(StatusCode::GATEWAY_TIMEOUT, None),
        _ => error_response(StatusCode::BAD_GATEWAY, "Bad gateway"),
    }
}
