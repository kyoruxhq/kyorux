use base64::{
    Engine as _, alphabet,
    engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig, general_purpose::STANDARD},
};
use bytes::Bytes;
use http::{HeaderValue, Response, StatusCode, Version, header};
use kyorux_pdk::{HttpCtx, PdkError};
use serde_json::{Map, Value, json};
use time::OffsetDateTime;

use crate::FunctionRequest;

pub(super) struct Payload {
    pub method: bool,
    pub uri: bool,
    pub headers: bool,
    pub body: bool,
    pub gateway: bool,
    pub skip_large: bool,
    pub base64: bool,
}

impl Payload {
    fn forwards(&self) -> bool {
        self.method || self.uri || self.headers || self.body
    }

    pub fn needs_body(&self) -> bool {
        self.gateway || self.body || !self.forwards()
    }

    pub async fn build(&self, ctx: &HttpCtx) -> Bytes {
        let value = if self.gateway {
            self.gateway(ctx)
        } else if self.forwards() {
            Value::Object(self.forward(ctx).await)
        } else {
            self.merge(ctx).await
        };
        Bytes::from(value.to_string())
    }

    async fn merge(&self, ctx: &HttpCtx) -> Value {
        let mut query = ctx.query_arguments();
        if let Ok((body, _)) = ctx.get_body(None, None, None).await {
            match body {
                Value::Object(body) => query.extend(body),
                Value::Array(body) if query.is_empty() && !body.is_empty() => {
                    return Value::Array(body);
                }
                Value::Array(body) => query.extend(
                    body.into_iter()
                        .enumerate()
                        .map(|(i, value)| ((i + 1).to_string(), value)),
                ),
                _ => {}
            }
        }
        Value::Object(query)
    }

    async fn forward(&self, ctx: &HttpCtx) -> Map<String, Value> {
        let mut output = Map::new();
        if self.method {
            output.insert("request_method".into(), ctx.upstream.method.as_str().into());
        }
        if self.uri {
            let path = &ctx.request.path;
            let target = ctx
                .request
                .raw_query
                .as_ref()
                .map_or_else(|| path.clone(), |query| format!("{path}?{query}"));
            output.insert("request_uri".into(), target.into());
            output.insert(
                "request_uri_args".into(),
                Value::Object(ctx.query_arguments()),
            );
        }
        if self.headers {
            output.insert("request_headers".into(), Value::Object(headers(ctx)));
        }
        if self.body {
            let raw = self.raw_bytes(ctx);
            let mut encode = false;
            match ctx.get_body(None, None, None).await {
                Ok((args, _)) => {
                    output.insert("request_body_args".into(), args);
                }
                Err(PdkError::Internal(error))
                    if error == "missing content type"
                        || error.starts_with("unsupported content type") =>
                {
                    output.insert("request_body_args".into(), json!({}));
                    let mime = ctx
                        .upstream
                        .headers
                        .get(header::CONTENT_TYPE)
                        .and_then(|v| v.to_str().ok());
                    if self.base64
                        && !matches!(
                            mime,
                            Some(
                                "text/plain"
                                    | "text/html"
                                    | "application/xml"
                                    | "text/xml"
                                    | "application/soap+xml"
                            )
                        )
                    {
                        encode = true;
                    }
                }
                Err(_) => {}
            }
            if encode {
                output.insert("request_body_base64".into(), true.into());
                output.insert(
                    "request_body".into(),
                    STANDARD.encode(raw.map_or(&[][..], Bytes::as_ref)).into(),
                );
            } else if let Some(raw) = raw {
                output.insert(
                    "request_body".into(),
                    String::from_utf8_lossy(raw).into_owned().into(),
                );
            }
        }
        output
    }

    fn raw_bytes<'a>(&self, ctx: &'a HttpCtx) -> Option<&'a Bytes> {
        match ctx.get_raw_body((!self.skip_large).then_some(0)) {
            Ok(raw) => (!raw.is_empty()).then_some(raw),
            Err(_) => {
                tracing::error!("request body was buffered to disk, too large");
                None
            }
        }
    }

    fn gateway(&self, ctx: &HttpCtx) -> Value {
        let request = ctx.shared.get::<FunctionRequest>();
        let path = request.map_or(ctx.request.path.as_str(), |req| &req.routed_path);
        let method = ctx.upstream.method.as_str();
        let host = &ctx.request.host;
        let (headers, multi_headers) = single_and_multiple(headers(ctx));
        let (query, multi_query) = single_and_multiple(ctx.query_arguments());
        let parameters: Map<String, Value> = ctx
            .uri_captures
            .iter()
            .filter(|(name, _)| !name.bytes().all(|b| b.is_ascii_digit()))
            .map(|(name, value)| (name.clone(), Value::from(value.as_str())))
            .collect();
        let mut identity = json!({"sourceIp": ctx.request.client_ip.to_string()});
        if let Some(agent) = headers.get("user-agent") {
            identity["userAgent"] = agent.clone();
        }
        let mut context = json!({
            "path": path,
            "httpMethod": method,
            "domainName": host,
            "domainPrefix": host.split('.').next().unwrap_or(host),
            "identity": identity,
            "resourcePath": path,
        });
        if let Some(request) = request {
            context["protocol"] = match request.version {
                Version::HTTP_10 => "HTTP/1",
                Version::HTTP_2 => "HTTP/2",
                Version::HTTP_3 => "HTTP/3",
                _ => "HTTP/1.1",
            }
            .into();
            let elapsed = request.started_at.as_millis();
            let start = OffsetDateTime::from_unix_timestamp(request.started_at.as_secs() as i64)
                .unwrap_or(OffsetDateTime::UNIX_EPOCH);
            let month = start.month().to_string();
            context["requestTime"] = format!(
                "{:02}/{}/{:04}:{:02}:{:02}:{:02} +0000",
                start.day(),
                &month[..3],
                start.year(),
                start.hour(),
                start.minute(),
                start.second()
            )
            .into();
            context["requestTimeEpoch"] = (elapsed as u64).into();
            context["requestId"] = request.id.as_str().into();
        }
        let raw = self.raw_bytes(ctx);
        let mut event = json!({
            "version": "1.0",
            "path": path,
            "httpMethod": method,
            "headers": headers,
            "multiValueHeaders": multi_headers,
            "pathParameters": parameters,
            "queryStringParameters": query,
            "multiValueQueryStringParameters": multi_query,
            "isBase64Encoded": self.base64,
            "requestContext": context,
        });
        if self.base64 {
            event["body"] = STANDARD.encode(raw.map_or(&[][..], Bytes::as_ref)).into();
        } else if let Some(raw) = raw {
            event["body"] = String::from_utf8_lossy(raw).into_owned().into();
        }
        event
    }
}

fn headers(ctx: &HttpCtx) -> Map<String, Value> {
    let mut headers = Map::new();
    for (name, value) in ctx.upstream.headers.iter().take(ctx.limits.request_headers) {
        let value = Value::from(String::from_utf8_lossy(value.as_bytes()).into_owned());
        match headers.entry(name.as_str()).or_insert(Value::Null) {
            slot @ Value::Null => *slot = value,
            Value::Array(values) => values.push(value),
            previous => *previous = Value::Array(vec![previous.take(), value]),
        }
    }
    headers
}

fn single_and_multiple(values: Map<String, Value>) -> (Map<String, Value>, Map<String, Value>) {
    let mut single = Map::new();
    let mut multiple = Map::new();
    for (name, value) in values {
        let (first, all) = match value {
            Value::Array(values) => (values[0].clone(), values),
            value => (value.clone(), vec![value]),
        };
        single.insert(name.clone(), first);
        multiple.insert(name, Value::Array(all));
    }
    (single, multiple)
}

pub(super) fn legacy_arrays(value: &mut Value) {
    match value {
        Value::Array(values) if values.is_empty() => *value = Value::Object(Map::new()),
        Value::Array(values) => values.iter_mut().for_each(legacy_arrays),
        Value::Object(values) => values.values_mut().for_each(legacy_arrays),
        _ => {}
    }
}

pub(super) fn unwrap_proxy(
    response: &mut Response<Bytes>,
    decoded: Option<Value>,
) -> Result<(), String> {
    let parsed = match decoded {
        Some(Value::String(body)) => decode(body.as_bytes())?,
        Some(value) => value,
        None => decode(response.body())?,
    };
    let status = parsed["statusCode"]
        .as_f64()
        .or_else(|| parsed["statusCode"].as_str()?.trim().parse().ok())
        .filter(|code| (100.0..=599.0).contains(code))
        .and_then(|code| StatusCode::from_u16(code as u16).ok())
        .ok_or("statusCode validation failed")?;
    let headers = parsed.get("headers");
    if headers.is_some_and(|headers| !headers.is_object() && !headers.is_array()) {
        return Err("headers must be a table".into());
    }
    let body = parsed
        .get("body")
        .map(|v| v.as_str().ok_or("body must be a string"))
        .transpose()?
        .unwrap_or_default();
    let encoded = parsed
        .get("isBase64Encoded")
        .map(|v| v.as_bool().ok_or("isBase64Encoded must be a boolean"))
        .transpose()?
        .unwrap_or(false);
    let bytes = if encoded {
        const DECODER: GeneralPurpose = GeneralPurpose::new(
            &alphabet::STANDARD,
            GeneralPurposeConfig::new()
                .with_decode_padding_mode(DecodePaddingMode::Indifferent)
                .with_decode_allow_trailing_bits(true),
        );
        Bytes::from(DECODER.decode(body).map_err(|_| "invalid base64 body")?)
    } else {
        Bytes::copy_from_slice(body.as_bytes())
    };
    let multi = parsed
        .get("multiValueHeaders")
        .filter(|value| !value.is_null());
    if multi.is_some_and(|headers| !headers.is_object() && !headers.is_array()) {
        return Err("multiValueHeaders must be a table".into());
    }
    for headers in [headers, multi]
        .into_iter()
        .flatten()
        .filter_map(Value::as_object)
    {
        for (name, values) in headers {
            let name = header::HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| "invalid response header name")?;
            response.headers_mut().remove(&name);
            let values = values
                .as_array()
                .map_or_else(|| std::slice::from_ref(values), Vec::as_slice);
            for value in values {
                let value = match value {
                    Value::String(value) => crate::escape_header_value(value),
                    Value::Number(value) => HeaderValue::from_str(&value.to_string())
                        .map_err(|_| "invalid response header value")?,
                    Value::Bool(value) => {
                        HeaderValue::from_static(if *value { "true" } else { "false" })
                    }
                    _ => return Err("invalid response header value".into()),
                };
                response.headers_mut().append(name.clone(), value);
            }
        }
    }
    *response.status_mut() = status;
    *response.body_mut() = bytes;
    Ok(())
}

fn decode(input: &[u8]) -> Result<Value, String> {
    serde_json::from_slice(input).map_err(|error| {
        let offset = input
            .split_inclusive(|&byte| byte == b'\n')
            .take(error.line().saturating_sub(1))
            .map(<[u8]>::len)
            .sum::<usize>();
        let column = (offset + error.column()).clamp(1, input.len().saturating_add(1));
        let token = if error.is_eof() {
            "T_END"
        } else {
            "invalid token"
        };
        format!("Expected value but found {token} at character {column}")
    })
}
