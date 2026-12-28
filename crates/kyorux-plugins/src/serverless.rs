use std::{fmt::Write, time::Duration};

use bytes::Bytes;
use http::{HeaderMap, Response, Version, header};
use kyorux_pdk::{
    LocalResponse,
    client::{ClientConfig, ClientError, HttpClient},
    schema::{ConfigReader, ERR_REQUIRED},
};
use serde_json::Value;

/// Request details used in API Gateway events, filled by the proxy at access.
#[derive(Clone)]
pub struct FunctionRequest {
    pub id: String,
    pub started_at: Duration,
    pub version: Version,
    pub routed_path: String,
}

/// Lets the proxy apply its configured Via and latency handling to a local exit.
#[derive(Clone, Copy)]
pub struct FunctionResponse {
    pub via: bool,
    pub lambda_wait: Option<Duration>,
}

pub(crate) fn string(
    reader: &mut ConfigReader<'_>,
    field: &'static str,
    default: Option<&str>,
    required: bool,
    referenceable: bool,
) -> Option<String> {
    let absent = reader.value(field).is_none_or(Value::is_null);
    if absent {
        if required && default.is_none() {
            reader.error(field, ERR_REQUIRED);
        }
        return default.map(str::to_owned);
    }
    let value = if referenceable {
        reader.referenceable(field)
    } else {
        reader.opt_string(field)
    }?;
    if value.is_empty() {
        reader.error(field, "length must be at least 1");
    }
    Some(value)
}

pub(crate) fn client(
    timeout: Duration,
    keepalive: Duration,
    verify: bool,
    max_response_bytes: usize,
) -> Result<HttpClient, ClientError> {
    HttpClient::new(ClientConfig {
        timeout,
        connect_timeout: timeout,
        keepalive,
        max_response_bytes,
        verify,
        ..Default::default()
    })
}

pub(crate) fn milliseconds(
    reader: &mut ConfigReader<'_>,
    name: &'static str,
    default: u32,
) -> Duration {
    let Some(value) = reader.opt_number(name) else {
        return Duration::from_millis(default.into());
    };
    if !(0.0..=u32::MAX.into()).contains(&value) {
        reader.error(name, "value should be between 0 and 4294967295");
    }
    let value = value as u32;
    match (name, value) {
        ("timeout", 0) => Duration::from_secs(60),
        ("keepalive", 0) => Duration::MAX,
        (_, value) => Duration::from_millis(value.into()),
    }
}

pub(crate) fn local(response: Response<Bytes>) -> LocalResponse {
    let (mut parts, body) = response.into_parts();
    clear_hop_headers(&mut parts.headers);
    if let Some(value) = parts.headers.get_mut(header::CONTENT_TYPE)
        && let Ok(content_type) = value.to_str()
        && let Some(with_charset) = local_charset(content_type)
    {
        *value = with_charset;
    }
    let mut result = LocalResponse::new(parts.status).with_body(body);
    result.headers = parts.headers;
    result
}

fn local_charset(content_type: &str) -> Option<http::HeaderValue> {
    let lower = content_type.to_ascii_lowercase();
    let media = lower.split(';').next()?.trim();
    if !matches!(
        media,
        "text/html"
            | "text/xml"
            | "text/plain"
            | "text/vnd.wap.wml"
            | "application/javascript"
            | "application/rss+xml"
    ) || lower
        .split(';')
        .skip(1)
        .any(|param| param.trim_start().starts_with("charset="))
    {
        return None;
    }
    format!("{content_type}; charset=UTF-8").parse().ok()
}

pub(crate) fn clear_hop_headers(headers: &mut HeaderMap) {
    let nominated: Vec<_> = headers
        .get_all(header::CONNECTION)
        .iter()
        .flat_map(|value| value.as_bytes().split(|&byte| byte == b','))
        .filter_map(|name| header::HeaderName::from_bytes(name.trim_ascii()).ok())
        .collect();
    for name in nominated {
        headers.remove(name);
    }
    for name in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "transfer-encoding",
        "upgrade",
        "content-length",
        "trailer",
    ] {
        headers.remove(name);
    }
}

pub(crate) fn uri_encode(bytes: &[u8]) -> String {
    let mut encoded = String::new();
    for &byte in bytes {
        if byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte) {
            encoded.push(byte as char);
        } else {
            write!(encoded, "%{byte:02X}").expect("writing to a String");
        }
    }
    encoded
}
