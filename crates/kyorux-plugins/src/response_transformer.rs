//! kong/plugins/response-transformer/{header_transformer,body_transformer}.lua
use async_trait::async_trait;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use kyorux_pdk::schema::{ConfigReader, ERR_REQUIRED, ERR_UNKNOWN, validate_header_name};
use kyorux_pdk::{
    ConfigError, Flow, HttpCtx, PdkResult, PluginFactory, PluginInstance, PluginScope,
};
use serde_json::Value;
use std::sync::Arc;

use crate::http_util::MediaType;
use crate::transform::{ORDER, Operation, edit_json};

pub struct ResponseTransformerFactory;

impl PluginFactory for ResponseTransformerFactory {
    fn name(&self) -> &'static str {
        "response-transformer"
    }
    fn version(&self) -> &'static str {
        crate::KONG_VERSION
    }
    fn priority(&self) -> i32 {
        800
    }

    fn build(
        &self,
        config: &Value,
        _: PluginScope,
    ) -> Result<Arc<dyn PluginInstance>, Vec<ConfigError>> {
        let mut r = ConfigReader::new(config);
        let mut result = Transformer::default();
        for (field, op) in ORDER {
            let Some(record) = r.value(field).filter(|v| !v.is_null()) else {
                continue;
            };
            let Some(record) = record.as_object() else {
                r.error(field, "expected a record");
                continue;
            };
            for (key, values) in record {
                let path = format!("{field}.{key}");
                let typed = matches!(op, Operation::Add | Operation::Append | Operation::Replace);
                if !matches!(key.as_str(), "headers" | "json") && !(typed && key == "json_types") {
                    r.error(&path, ERR_UNKNOWN);
                    continue;
                }
                let Some(values) = values.as_array() else {
                    r.error(
                        &path,
                        if values.is_null() {
                            ERR_REQUIRED
                        } else {
                            "expected an array"
                        },
                    );
                    continue;
                };
                for (i, item) in values.iter().enumerate() {
                    let path = format!("{path}[{i}]");
                    let Some(entry) = item.as_str() else {
                        r.error(&path, "expected a string");
                        continue;
                    };
                    if key == "json_types" {
                        if !matches!(entry, "boolean" | "number" | "string") {
                            r.error(&path, "expected one of: boolean, number, string");
                        }
                        continue;
                    }
                    if entry.is_empty() {
                        r.error(&path, "length must be at least 1");
                        continue;
                    }
                    let (name, value) = entry.split_once(':').unwrap_or((entry, ""));
                    let value = value.trim_start_matches(':');
                    if name.is_empty() || op != Operation::Remove && !entry.contains(':') {
                        r.error(&path, format!("invalid value: {entry}"));
                        continue;
                    }
                    if key == "headers" {
                        match HeaderChange::parse(op, name, value) {
                            Ok(rule) => result.headers.push(rule),
                            Err(e) => r.error(&path, e),
                        }
                    } else {
                        let kind = record
                            .get("json_types")
                            .and_then(|v| v.get(i))
                            .and_then(Value::as_str);
                        let value = match op {
                            Operation::Remove => Some(Value::Null),
                            Operation::Rename => (!value.is_empty()).then(|| Value::from(value)),
                            _ => json_value(value, kind),
                        };
                        result.json.push((op, name.into(), value));
                    }
                }
            }
        }
        r.finish()?;
        Ok(Arc::new(result))
    }
}

fn json_value(input: &str, kind: Option<&str>) -> Option<Value> {
    // The iterator converts an empty right hand side to nil, encoded as "null".
    let encoded = Value::from(input).to_string();
    let text = if input.is_empty() {
        "null".into()
    } else {
        encoded[1..encoded.len() - 1].replace(r#"\""#, "\"")
    };
    match kind {
        Some("boolean") => Some(Value::Bool(text == "true")),
        Some("number") => {
            let text = text.trim();
            if let Ok(n) = text.parse::<i64>() {
                return Some(n.into());
            }
            serde_json::Number::from_f64(text.parse().ok()?).map(Value::Number)
        }
        _ => Some(Value::String(text)),
    }
}

#[derive(Default)]
struct Transformer {
    headers: Vec<HeaderChange>,
    json: Vec<(Operation, String, Option<Value>)>,
}

enum HeaderChange {
    Remove(HeaderName),
    Rename(HeaderName, HeaderName),
    Set(Operation, HeaderName, HeaderValue),
}

impl HeaderChange {
    fn parse(op: Operation, key: &str, value: &str) -> Result<Self, String> {
        let parse = |s: &str| {
            let invalid = || format!("'{s}' is not a valid header");
            if op == Operation::Rename {
                validate_header_name(s).map_err(|_| invalid())?;
            }
            HeaderName::from_bytes(s.as_bytes()).map_err(|_| invalid())
        };
        let name = parse(key)?;
        Ok(match op {
            Operation::Remove => Self::Remove(name),
            Operation::Rename => Self::Rename(name, parse(value)?),
            _ => Self::Set(op, name, crate::escape_header_value(value)),
        })
    }

    fn apply(&self, original: &HeaderMap, headers: &mut HeaderMap) {
        match self {
            Self::Remove(name) => {
                headers.remove(name);
            }
            Self::Rename(old, new) if original.contains_key(old) => {
                headers.remove(new);
                for value in original.get_all(old) {
                    headers.append(new.clone(), value.clone());
                }
                headers.remove(old);
            }
            Self::Set(Operation::Append, name, value) => {
                headers.append(name.clone(), value.clone());
            }
            Self::Set(op, name, value)
                if !value.is_empty()
                    && original.contains_key(name) == (*op == Operation::Replace) =>
            {
                headers.insert(name.clone(), value.clone());
            }
            _ => (),
        }
    }
}

fn is_json(headers: &HeaderMap) -> bool {
    headers.get(header::CONTENT_TYPE).is_some_and(|value| {
        value.as_bytes().split(|b| *b == b',').any(|item| {
            MediaType::parse(item.trim_ascii()).is_some_and(|mime| {
                mime.kind.eq_ignore_ascii_case(b"application")
                    && mime
                        .subtype
                        .rsplit(|b| *b == b'+')
                        .next()
                        .is_some_and(|s| s.eq_ignore_ascii_case(b"json"))
            })
        })
    })
}

#[derive(Clone)]
struct TransformJson;

impl Transformer {
    fn edits_existing_json(&self) -> bool {
        self.json.iter().any(|(op, _, _)| {
            matches!(
                op,
                Operation::Remove | Operation::Replace | Operation::Rename
            )
        })
    }
}

#[async_trait]
impl PluginInstance for Transformer {
    fn instrumented_phases(&self) -> kyorux_pdk::InstrumentedPhases {
        kyorux_pdk::InstrumentedPhases {
            access: self.edits_existing_json(),
            header_filter: true,
        }
    }

    async fn access(&self, ctx: &mut HttpCtx) -> PdkResult<Flow> {
        if self.edits_existing_json() {
            for name in [header::ACCEPT_ENCODING, header::RANGE, header::IF_RANGE] {
                ctx.upstream.clear_header(name.as_str());
            }
        }
        Ok(Flow::Continue)
    }

    fn needs_service_response_headers(&self) -> bool {
        self.edits_existing_json()
    }

    fn header_filter(&self, ctx: &mut HttpCtx) -> PdkResult<()> {
        let status = ctx.response.status.unwrap_or(StatusCode::OK);
        let headers = &mut ctx.response.headers;
        let clear_length = !self.json.is_empty()
            && (is_json(headers)
                || self.edits_existing_json() && is_json(&ctx.service_response_headers));
        let encoded = headers
            .get_all(header::CONTENT_ENCODING)
            .iter()
            .chain(
                ctx.service_response_headers
                    .get_all(header::CONTENT_ENCODING)
                    .iter(),
            )
            .any(|value| {
                !value
                    .as_bytes()
                    .trim_ascii()
                    .eq_ignore_ascii_case(b"identity")
            });
        let partial = status == StatusCode::PARTIAL_CONTENT
            || headers.contains_key(header::CONTENT_RANGE)
            || ctx.service_response_status == Some(StatusCode::PARTIAL_CONTENT)
            || ctx
                .service_response_headers
                .contains_key(header::CONTENT_RANGE);
        if !self.headers.is_empty() {
            let original =
                kyorux_pdk::ArgumentLimits::headers(headers, ctx.limits.response_headers)
                    .into_owned();
            for rule in &self.headers {
                rule.apply(&original, headers);
            }
        }
        if self.edits_existing_json()
            && ctx.request.method != Method::HEAD
            && !status.is_informational()
            && !matches!(status, StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED)
            && (partial || encoded && (clear_length || is_json(headers)))
        {
            ctx.response.status = Some(StatusCode::BAD_GATEWAY);
            for name in [
                header::CONTENT_ENCODING,
                header::CONTENT_RANGE,
                header::CONTENT_LENGTH,
                header::TRANSFER_ENCODING,
                header::ETAG,
                header::TRAILER,
            ] {
                headers.remove(name);
            }
            ctx.suppress_response_body = true;
            return Ok(());
        }
        if clear_length {
            headers.remove(header::CONTENT_LENGTH);
        }
        // Proxied headers move out of HttpCtx before the first body callback.
        if !self.json.is_empty() && (is_json(headers) || clear_length && self.edits_existing_json())
        {
            ctx.shared.insert(TransformJson);
            ctx.response_body.buffer();
        }
        Ok(())
    }

    fn body_filter(&self, ctx: &mut HttpCtx, chunk: &[u8], end: bool) -> PdkResult<()> {
        if !end || ctx.shared.get::<TransformJson>().is_none() {
            return Ok(());
        }
        let Ok(mut body) = serde_json::from_slice::<Value>(chunk) else {
            // Response headers have already been sent for streamed upstream replies.
            if self.edits_existing_json() && !chunk.is_empty() {
                ctx.response_body
                    .set_raw_body(r#"{"message":"Invalid upstream JSON response"}"#);
                tracing::warn!("response-transformer could not decode upstream JSON");
            }
            return Ok(());
        };
        if let Some(fields) = body.as_object_mut() {
            for (op, key, value) in &self.json {
                if let Some(value) = value {
                    edit_json(fields, *op, key, value.clone());
                }
            }
        }
        ctx.response_body.set_raw_body(body.to_string());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kyorux_pdk::{MemoryStore, RequestInfo, SharedDicts};
    use serde_json::json;

    fn context() -> HttpCtx {
        let mut headers = HeaderMap::new();
        headers.insert(header::ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
        headers.insert(header::RANGE, HeaderValue::from_static("bytes=0-63"));
        let mut ctx = HttpCtx::new(
            RequestInfo {
                method: Method::GET,
                scheme: "http".into(),
                host: "example.test".into(),
                path: "/".into(),
                raw_query: None,
                headers,
                client_ip: "127.0.0.1".parse().unwrap(),
            },
            Arc::new(MemoryStore::default()),
            Arc::new(SharedDicts::new()),
        );
        ctx.response.status = Some(StatusCode::OK);
        ctx.response.headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        ctx
    }

    #[tokio::test]
    async fn removals_require_a_complete_identity_encoded_response() {
        // Rust-only: Kong can forward encoded or partial JSON unchanged.
        let plugin = ResponseTransformerFactory
            .build(
                &json!({"remove": {"json": ["private"]}}),
                PluginScope::default(),
            )
            .unwrap();
        for (status, encoding) in [
            (StatusCode::PARTIAL_CONTENT, "identity"),
            (StatusCode::OK, "gzip"),
        ] {
            let mut ctx = context();
            plugin.access(&mut ctx).await.unwrap();
            assert!(!ctx.upstream.headers.contains_key(header::RANGE));
            assert!(!ctx.upstream.headers.contains_key(header::ACCEPT_ENCODING));
            ctx.response.status = Some(status);
            ctx.response
                .headers
                .insert(header::CONTENT_ENCODING, HeaderValue::from_static(encoding));
            plugin.header_filter(&mut ctx).unwrap();
            assert_eq!(ctx.response.status, Some(StatusCode::BAD_GATEWAY));
            assert!(ctx.suppress_response_body);
        }
        for (input, expected) in [
            (r#"{"private":"value","public":1}"#, r#"{"public":1}"#),
            (
                r#"{"private":"value"#,
                r#"{"message":"Invalid upstream JSON response"}"#,
            ),
        ] {
            let mut ctx = context();
            plugin.header_filter(&mut ctx).unwrap();
            assert!(
                ctx.response_body
                    .begin(bytes::Bytes::from_static(input.as_bytes()), true)
            );
            plugin
                .body_filter(&mut ctx, input.as_bytes(), true)
                .unwrap();
            assert_eq!(ctx.response_body.finish(true).unwrap(), expected);
        }
    }
}
