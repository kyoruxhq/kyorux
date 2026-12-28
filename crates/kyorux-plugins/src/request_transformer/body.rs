use bytes::Bytes;
use http::{HeaderMap, Method, header};
use kyorux_pdk::{HttpCtx, PdkError, PdkResult};
use serde_json::Value;

use super::{Change, Inputs, Operation, RequestTransformer, query};
use crate::http_util::MediaType;
use crate::transform::{edit_json, truthy};

const FORM: &str = "application/x-www-form-urlencoded";

impl RequestTransformer {
    pub(super) fn copies_form(&self) -> bool {
        matches!(
            self.method,
            Some(Method::GET | Method::HEAD | Method::TRACE)
        )
    }
}

fn content_type(headers: &HeaderMap) -> Option<&str> {
    headers.get(header::CONTENT_TYPE)?.to_str().ok()
}

pub(super) fn is_form(headers: &HeaderMap) -> bool {
    content_type(headers).is_some_and(|s| s.to_ascii_lowercase().contains(FORM))
}

pub(super) async fn transform(
    ctx: &HttpCtx,
    changes: &[Change],
    inputs: &Inputs<'_>,
) -> PdkResult<Option<Vec<u8>>> {
    let Some(mime) = content_type(inputs.headers) else {
        return Ok(None);
    };
    let kind = mime.to_ascii_lowercase();
    // The proxy already buffers the complete request within its body limit.
    let raw = ctx.get_raw_body(Some(0))?.clone();
    if kind.contains("application/json") {
        let mut body = if raw.is_empty() {
            Value::Object(Default::default())
        } else if let Ok(body) = serde_json::from_slice::<Value>(&raw) {
            body
        } else {
            return Ok(None);
        };
        let Some(fields) = body.as_object_mut() else {
            return Ok(None);
        };
        let mut changed = false;
        for change in changes {
            let op = change.operation;
            if raw.is_empty() && !matches!(op, Operation::Add | Operation::Append) {
                continue;
            }
            let value = change.value(inputs)?.unwrap_or_default();
            let text = String::from_utf8(value)
                .map_err(|_| PdkError::Internal("invalid UTF-8 in JSON body template".into()))?;
            if op == Operation::Rename && (text == change.name || !truthy(fields.get(&change.name)))
            {
                continue;
            }
            changed |= edit_json(fields, op, &change.name, Value::String(text));
        }
        return Ok(changed.then(|| body.to_string().into_bytes()));
    }
    if kind.contains("multipart/form-data") {
        return multipart(ctx, mime, &raw, changes, inputs).await;
    }
    if kind.contains(FORM) {
        let mut fields = query::parse_with_limit(&raw, usize::MAX);
        if query::apply(&mut fields, changes, inputs)? && (!raw.is_empty() || !fields.is_empty()) {
            return Ok(Some(query::serialize(&fields).into_bytes()));
        }
    }
    Ok(None)
}

struct Part {
    name: String,
    headers: Bytes,
    value: Bytes,
}

impl Part {
    fn simple(name: String, value: Bytes) -> PdkResult<Self> {
        if name.contains(['\r', '\n', '"']) {
            return Err(PdkError::Internal("invalid multipart field name".into()));
        }
        let headers = format!("Content-Disposition: form-data; name=\"{name}\"").into();
        Ok(Self {
            name,
            headers,
            value,
        })
    }
}

async fn multipart(
    ctx: &HttpCtx,
    mime: &str,
    raw: &Bytes,
    changes: &[Change],
    inputs: &Inputs<'_>,
) -> PdkResult<Option<Vec<u8>>> {
    let Some(boundary) = MediaType::parse(mime.as_bytes())
        .and_then(|m| m.params.get(b"boundary".as_slice()).copied())
    else {
        return Ok(None);
    };
    let mut parts = Vec::new();
    if !raw.is_empty() {
        let Ok(fields) = ctx.upstream.multipart_fields(Some(mime), Some(0)).await else {
            return Ok(None);
        };
        // Retain original headers (including filenames) and binary data on untouched parts.
        let marker = [b"--".as_slice(), boundary, b"\r\n"].concat();
        let Some(mut start) = raw.windows(marker.len()).position(|w| w == marker) else {
            return Ok(None);
        };
        for (name, value) in fields {
            if !raw
                .get(start..)
                .is_some_and(|tail| tail.starts_with(&marker))
            {
                return Ok(None);
            }
            start += marker.len();
            let Some(len) = raw[start..].windows(4).position(|w| w == b"\r\n\r\n") else {
                return Ok(None);
            };
            let headers = raw.slice(start..start + len);
            start += len + 4 + value.len() + 2;
            parts.push(Part {
                name,
                headers,
                value,
            });
        }
    }
    let mut changed = false;
    // Unlike the other formats, multipart renames before removing and never appends.
    for op in [
        Operation::Rename,
        Operation::Remove,
        Operation::Replace,
        Operation::Add,
    ] {
        if raw.is_empty() && op != Operation::Add {
            continue;
        }
        for change in changes.iter().filter(|c| c.operation == op) {
            let key = &change.name;
            let existing = parts.iter().position(|p| &p.name == key);
            let value = change.value(inputs)?.unwrap_or_default();
            match (op, existing) {
                (Operation::Rename, Some(index)) if key.as_bytes() != value => {
                    let name = String::from_utf8(value)
                        .map_err(|_| PdkError::Internal("invalid multipart field name".into()))?;
                    let part = Part::simple(name, parts[index].value.clone())?;
                    if let Some(dest) = parts.iter_mut().find(|p| p.name == part.name) {
                        *dest = part;
                    } else {
                        parts.push(part);
                    }
                    parts.retain(|p| &p.name != key);
                }
                (Operation::Remove, _) => parts.retain(|p| &p.name != key),
                (Operation::Replace, Some(_)) => {
                    parts.retain(|p| &p.name != key);
                    parts.push(Part::simple(key.clone(), value.into())?);
                }
                (Operation::Add, None) => parts.push(Part::simple(key.clone(), value.into())?),
                _ => continue,
            }
            changed = true;
        }
    }
    if !changed {
        return Ok(None);
    }
    let mut out = Vec::new();
    for part in parts {
        out.extend_from_slice(b"--");
        out.extend_from_slice(boundary);
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(&part.headers);
        out.extend_from_slice(b"\r\n\r\n");
        out.extend_from_slice(&part.value);
        out.extend_from_slice(b"\r\n");
    }
    if !out.is_empty() {
        out.extend_from_slice(b"--");
        out.extend_from_slice(boundary);
        out.extend_from_slice(b"--\r\n");
    }
    Ok(Some(out))
}
