//! Kong request codecs and opt-in body filters.
use bytes::{Bytes, BytesMut};
use http::{HeaderValue, header};
use serde_json::{Map, Value};

use crate::{HttpCtx, PdkError, PdkResult, UpstreamRequest};

pub const CLIENT_BODY_BUFFER_SIZE: usize = 8192;
pub const CLIENT_MAX_BODY_SIZE: usize = 100 * 1024 * 1024;
const FORM: &str = "application/x-www-form-urlencoded";
const JSON: &str = "application/json";
const MULTIPART: &str = "multipart/form-data";

fn error(s: impl Into<String>) -> PdkError {
    PdkError::Internal(s.into())
}

impl HttpCtx {
    pub fn query_arguments(&self) -> Map<String, Value> {
        self.upstream.query_arguments_with_limit(self.limits.query)
    }

    pub fn get_raw_body(&self, max_allowed_file_size: Option<i64>) -> PdkResult<&Bytes> {
        self.upstream.get_raw_body(max_allowed_file_size)
    }

    pub async fn get_body(
        &self,
        mime: Option<&str>,
        max_args: Option<usize>,
        max_allowed_file_size: Option<i64>,
    ) -> PdkResult<(Value, &'static str)> {
        self.upstream
            .get_body(
                mime,
                max_args.or(Some(self.limits.post)),
                max_allowed_file_size,
            )
            .await
    }
}

impl UpstreamRequest {
    /// OpenResty's default query argument limit, including repeated values and bare flags.
    pub fn query_arguments(&self) -> Map<String, Value> {
        self.query_arguments_with_limit(100)
    }

    pub fn query_arguments_with_limit(&self, max: usize) -> Map<String, Value> {
        decode_arguments(self.raw_query.as_deref().unwrap_or("").as_bytes(), max)
    }

    /// Called once by the proxy. The in-memory replay copy models nginx's spill threshold.
    pub fn load_body(&mut self, data: Bytes) {
        self.spilled = data.len() > CLIENT_BODY_BUFFER_SIZE;
        self.body = Some(data);
    }

    /// Temporarily lend the buffered bytes to a plugin runtime.
    pub fn take_buffered_body(&mut self) -> Option<Bytes> {
        self.body.take()
    }

    /// Restore bytes lent to a plugin runtime, preserving the spill state.
    pub fn restore_buffered_body(&mut self, data: Option<Bytes>) {
        self.body = data;
    }

    pub fn buffered_body(&self) -> Option<&Bytes> {
        self.body.as_ref()
    }

    pub fn get_raw_body(&self, max_allowed_file_size: Option<i64>) -> PdkResult<&Bytes> {
        let data = self
            .body
            .as_ref()
            .ok_or_else(|| error("plugin must declare needs_request_body"))?;
        if self.spilled {
            let max = max_allowed_file_size.unwrap_or(-1);
            if max < 0 {
                return Err(error(
                    "request body did not fit into client body buffer, consider raising 'client_body_buffer_size'",
                ));
            }
            if max > 0 && data.len() as u64 > max as u64 {
                return Err(error(format!(
                    "request body file too big: {} > {max}",
                    data.len()
                )));
            }
        }
        Ok(data)
    }

    fn content_type(&self) -> Option<&str> {
        self.headers.get(header::CONTENT_TYPE)?.to_str().ok()
    }

    pub async fn get_body(
        &self,
        mime: Option<&str>,
        max_args: Option<usize>,
        max_allowed_file_size: Option<i64>,
    ) -> PdkResult<(Value, &'static str)> {
        let mime = mime
            .or_else(|| self.content_type())
            .ok_or_else(|| error("missing content type"))?;
        let kind = mime.split(';').next().unwrap().to_ascii_lowercase();
        if kind.starts_with(FORM) {
            let max = max_args.unwrap_or(100);
            if max == 0 {
                return Err(error("max_args must be >= 1"));
            }
            if max > 1000 {
                return Err(error("max_args must be <= 1000"));
            }
            if self.spilled {
                return Err(error("request body in temp file not supported"));
            }
            return Ok((arguments(self.get_raw_body(None)?, max), FORM));
        }
        if kind.starts_with(JSON) {
            let data = self.get_raw_body(max_allowed_file_size)?;
            let value = serde_json::from_slice::<Value>(data)
                .ok()
                .filter(|v| v.is_object() || v.is_array())
                .ok_or_else(|| error("invalid json body"))?;
            return Ok((value, JSON));
        }
        if kind.starts_with(MULTIPART) {
            let mut values = Map::new();
            for (name, bytes) in self
                .multipart_fields(Some(mime), max_allowed_file_size)
                .await?
            {
                let text = std::str::from_utf8(&bytes)
                    .map_err(|_| error("binary multipart field requires multipart_fields"))?;
                append(&mut values, name, Value::from(text));
            }
            return Ok((Value::Object(values), MULTIPART));
        }
        Err(error(format!("unsupported content type '{mime}'")))
    }

    /// Binary-safe form of multipart get_body. Preserves field order and duplicates.
    pub async fn multipart_fields(
        &self,
        mime: Option<&str>,
        max_allowed_file_size: Option<i64>,
    ) -> PdkResult<Vec<(String, Bytes)>> {
        let mime = mime
            .or_else(|| self.content_type())
            .ok_or_else(|| error("missing content type"))?;
        let data = self.get_raw_body(max_allowed_file_size)?;
        let boundary =
            multer::parse_boundary(mime).map_err(|_| error("unable to decode multipart body"))?;
        let stream = futures_util::stream::iter([Ok::<_, std::io::Error>(data.clone())]);
        let mut parts = multer::Multipart::new(stream, boundary);
        let mut fields = Vec::new();
        let invalid = |_| error("unable to read multipart values");
        while let Some(field) = parts.next_field().await.map_err(invalid)? {
            let name = field
                .name()
                .ok_or_else(|| error("missing multipart name"))?
                .to_owned();
            fields.push((name, field.bytes().await.map_err(invalid)?));
        }
        Ok(fields)
    }

    /// Binary counterpart to set_body for multipart uploads. Like Kong's
    /// structured setter, writes sorted simple fields and rejects arrays.
    pub fn set_multipart_fields(
        &mut self,
        mut fields: Vec<(String, Bytes)>,
        mime: Option<&str>,
    ) -> PdkResult<()> {
        let mime = mime
            .or_else(|| self.content_type())
            .ok_or_else(|| error("missing content type"))?;
        let mut boundary = multer::parse_boundary(mime).unwrap_or_default();
        fields.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        if fields.windows(2).any(|p| p[0].0 == p[1].0) {
            return Err(error("multipart values must be scalars"));
        }
        loop {
            let marker = format!("\n--{boundary}");
            if !boundary.is_empty()
                && !fields
                    .iter()
                    .any(|(_, v)| v.windows(marker.len()).any(|w| w == marker.as_bytes()))
            {
                break;
            }
            let mut bytes = [0; 8];
            openssl::rand::rand_bytes(&mut bytes)
                .map_err(|_| error("boundary generation failed"))?;
            boundary = u64::from_ne_bytes(bytes).to_string();
        }
        let mut body = Vec::new();
        for (name, value) in fields {
            if name.contains(['\r', '\n', '"']) {
                return Err(error(format!("invalid multipart field {name:?}")));
            }
            body.extend_from_slice(
                format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n")
                    .as_bytes(),
            );
            body.extend_from_slice(&value);
            body.extend_from_slice(b"\r\n");
        }
        body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
        let value = HeaderValue::from_str(&format!("{MULTIPART}; boundary={boundary}"))
            .map_err(|_| error("invalid content type"))?;
        self.set_header(header::CONTENT_TYPE, value);
        self.set_raw_body(body);
        Ok(())
    }

    pub fn set_raw_body(&mut self, data: impl Into<Bytes>) {
        let data = data.into();
        self.clear_header("transfer-encoding");
        self.set_header(header::CONTENT_LENGTH, HeaderValue::from(data.len()));
        self.spilled = false;
        self.body = Some(data);
    }

    pub fn set_body(&mut self, args: &Value, content_type: Option<&str>) -> PdkResult<()> {
        let mime = content_type.or_else(|| self.content_type()).ok_or_else(|| {
            error(
                "content type was neither explicitly given as an argument or received as a header",
            )
        })?;
        let object = || {
            args.as_object()
                .ok_or_else(|| error("args must be a table"))
        };
        let (body, content_type) = match mime.split(';').next().unwrap() {
            JSON if args.is_object() || args.is_array() => (args.to_string(), mime.to_owned()),
            JSON => return Err(error("args must be a table")),
            FORM => (encode_form(object()?)?, mime.to_owned()),
            MULTIPART => {
                let mut fields = Vec::new();
                for (name, value) in object()? {
                    let bytes = match value {
                        Value::String(s) => Bytes::copy_from_slice(s.as_bytes()),
                        Value::Bool(_) | Value::Number(_) => Bytes::from(value.to_string()),
                        _ => return Err(error(format!("invalid multipart field {name:?}"))),
                    };
                    fields.push((name.clone(), bytes));
                }
                return self.set_multipart_fields(fields, content_type);
            }
            _ => return Err(error(format!("unsupported content type {mime}"))),
        };
        let value =
            HeaderValue::from_str(&content_type).map_err(|_| error("invalid content type"))?;
        self.set_header(header::CONTENT_TYPE, value);
        self.set_raw_body(body);
        Ok(())
    }
}

pub(crate) fn append(map: &mut Map<String, Value>, name: String, value: Value) {
    match map.entry(name).or_insert(Value::Null) {
        slot @ Value::Null => *slot = value,
        Value::Array(values) => values.push(value),
        prev => *prev = Value::Array(vec![prev.take(), value]),
    }
}

/// Parse a bounded sequence of URL-encoded arguments, including bare flags.
pub fn arguments(input: &[u8], max: usize) -> Value {
    Value::Object(decode_arguments(input, max))
}

fn decode_arguments(input: &[u8], max: usize) -> Map<String, Value> {
    let mut args = Map::new();
    for pair in input
        .split(|&b| b == b'&')
        .filter(|p| !p.is_empty())
        .take(max)
    {
        if let Some((key, value)) = form_urlencoded::parse(pair).next()
            && !key.is_empty()
        {
            let value = if pair.contains(&b'=') {
                Value::from(value.into_owned())
            } else {
                Value::Bool(true)
            };
            append(&mut args, key.into_owned(), value);
        }
    }
    args
}

fn escape(text: &str) -> String {
    use std::fmt::Write;
    let mut encoded = String::new();
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"!'()*-_.~".contains(&byte) {
            encoded.push(byte as char);
        } else {
            write!(encoded, "%{byte:02X}").unwrap();
        }
    }
    encoded
}

pub fn encode_form(args: &Map<String, Value>) -> PdkResult<String> {
    let mut groups = Vec::new();
    for (name, value) in args {
        let name = escape(name);
        let mut group = Vec::new();
        for v in value
            .as_array()
            .map_or(std::slice::from_ref(value), Vec::as_slice)
        {
            match v {
                Value::Bool(true) => group.push(name.clone()),
                Value::Bool(false) => (),
                Value::String(s) => group.push(format!("{name}={}", escape(s))),
                Value::Number(n) => group.push(format!("{name}={n}")),
                _ => return Err(error(format!("invalid form value for {name}"))),
            }
        }
        if !group.is_empty() {
            groups.push(group.join("&"));
        }
    }
    groups.sort_unstable();
    Ok(groups.join("&"))
}

/// Opt in during header_filter. Buffered mode takes precedence across the chain.
#[derive(Default)]
pub struct ResponseBody {
    enabled: bool,
    buffer: Option<BytesMut>,
    current: Option<Bytes>,
    finished: bool,
    collected: BytesMut,
    replacement: Option<Bytes>,
}

impl ResponseBody {
    pub fn chunks(&mut self) {
        self.enabled = true;
    }
    pub fn buffer(&mut self) {
        self.enabled = true;
        self.buffer.get_or_insert_default();
    }
    pub fn enabled(&self) -> bool {
        self.enabled
    }
    pub fn finished(&self) -> bool {
        self.finished
    }

    pub fn get_raw_body(&self) -> Option<&Bytes> {
        self.current.as_ref()
    }
    pub fn set_chunk(&mut self, body: impl Into<Bytes>) {
        self.current = Some(body.into());
    }
    pub fn end(&mut self) {
        self.finished = true;
    }

    /// Kong's get_raw_body withholds each chunk until EOF.
    pub fn collect_chunk(&mut self, end: bool, max: usize) -> PdkResult<Option<&Bytes>> {
        if let Some(chunk) = &self.current {
            if self.collected.len().saturating_add(chunk.len()) > max {
                self.collected.clear();
                return Err(error("response body exceeds Lua buffer limit"));
            }
            if end && self.collected.is_empty() {
                return Ok(self.current.as_ref());
            }
            self.collected.extend_from_slice(chunk);
        }
        self.current = end.then(|| self.collected.split().freeze());
        Ok(self.current.as_ref())
    }

    pub fn replace(&mut self, body: Bytes) {
        self.enabled = true;
        self.replacement = Some(body);
    }

    pub fn set_raw_body(&mut self, body: impl Into<Bytes>) {
        self.collected.clear();
        let body = body.into();
        self.current = Some(if body.is_empty() {
            Bytes::from_static(b"\n")
        } else {
            body
        });
        self.finished = true;
    }
    /// Begin a filter pass. Withhold output until EOF in buffered mode.
    pub fn begin(&mut self, chunk: Bytes, end: bool) -> bool {
        if self.finished {
            return false;
        }
        if let Some(replacement) = self.replacement.take() {
            self.current = Some(replacement);
            self.finished = true;
            return true;
        }
        self.current = Some(if let Some(buffer) = &mut self.buffer {
            if end && buffer.is_empty() {
                chunk
            } else {
                buffer.extend_from_slice(&chunk);
                if !end {
                    return false;
                }
                buffer.split().freeze()
            }
        } else {
            chunk
        });
        true
    }
    pub fn finish(&mut self, end: bool) -> Option<Bytes> {
        self.finished |= end;
        self.current.take()
    }
}
