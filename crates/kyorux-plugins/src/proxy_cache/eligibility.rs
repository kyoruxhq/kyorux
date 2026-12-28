use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::http_util::{MediaType, parse_http_time};
use http::{HeaderMap, HeaderName, HeaderValue, header};
use kyorux_pdk::{PdkError, PdkResult};

#[derive(Default)]
pub(super) struct Directives<'a> {
    fields: HashMap<Vec<u8>, Option<&'a [u8]>>,
    invalid_quoting: bool,
}

impl<'a> Directives<'a> {
    pub fn read(headers: &'a HeaderMap) -> Self {
        let mut directives = Self::default();
        for value in headers.get_all(header::CACHE_CONTROL) {
            let mut quoted = false;
            let mut escaped = false;
            for part in value.as_bytes().split(|&byte| {
                if escaped {
                    escaped = false;
                } else if quoted && byte == b'\\' {
                    escaped = true;
                } else if byte == b'"' {
                    quoted = !quoted;
                }
                byte == b',' && !quoted
            }) {
                let part = part.trim_ascii_start();
                let mut pair = part.splitn(2, |&byte| byte == b'=');
                let name = pair.next().expect("directive name").trim_ascii_end();
                let value = pair.next();
                if !name.is_empty() {
                    directives.fields.insert(name.to_ascii_lowercase(), value);
                }
            }
            directives.invalid_quoting |= quoted;
        }
        directives
    }

    pub fn has(&self, name: &[u8]) -> bool {
        self.fields.contains_key(name)
    }

    pub fn forbids_storage(&self) -> bool {
        [b"private".as_slice(), b"no-store", b"no-cache"]
            .iter()
            .any(|name| self.has(name))
    }

    pub fn permits_shared_reuse(&self) -> bool {
        !self.invalid_quoting
            && (self.fields.get(b"public".as_slice()) == Some(&None)
                || self.fields.get(b"must-revalidate".as_slice()) == Some(&None)
                || self
                    .fields
                    .get(b"s-maxage".as_slice())
                    .is_some_and(|value| {
                        value.is_some_and(|value| {
                            let value = value.trim_ascii();
                            !value.is_empty() && value.iter().all(u8::is_ascii_digit)
                        })
                    }))
    }

    fn number(&self, name: &[u8]) -> Option<f64> {
        let value = self.fields.get(name)?.as_ref()?.trim_ascii();
        let value = std::str::from_utf8(value).ok()?;
        value.parse::<f64>().ok().filter(|n| n.is_finite())
    }

    pub fn request_limit(&self, name: &str) -> PdkResult<Option<f64>> {
        let value = self.number(name.as_bytes());
        if value.is_none() && self.has(name.as_bytes()) {
            return Err(PdkError::Internal(format!(
                "proxy-cache: nonnumeric Cache-Control {name}"
            )));
        }
        Ok(value)
    }

    pub fn response_ttl(&self, headers: &HeaderMap, now: u64) -> f64 {
        // s-maxage takes precedence even when zero.
        for name in [b"s-maxage".as_slice(), b"max-age"] {
            if self.has(name) {
                return self.number(name).unwrap_or_default().max(0.0);
            }
        }
        headers
            .get_all(header::EXPIRES)
            .iter()
            .next_back()
            .and_then(|value| parse_http_time(value.to_str().ok()?))
            .map_or(0.0, |date| date.saturating_sub(now) as f64)
    }
}

pub(super) fn seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub(super) fn content_matches(headers: &HeaderMap, allowed: &[String]) -> bool {
    let mut content_types = headers.get_all(header::CONTENT_TYPE).iter();
    let Some(actual) = content_types.next().filter(|value| !value.is_empty()) else {
        return false;
    };
    if content_types.next().is_some() {
        return false;
    }
    let actual = MediaType::parse(actual.as_bytes()).unwrap_or_default();
    allowed
        .iter()
        .filter_map(|value| MediaType::parse(value.as_bytes()))
        .any(|expected| {
            (expected.kind == b"*" || expected.kind.eq_ignore_ascii_case(actual.kind))
                && (expected.subtype == b"*"
                    || expected.subtype.eq_ignore_ascii_case(actual.subtype))
                && expected.params == actual.params
        })
}

/// Record the request values for every field named by either response head.
/// Forwarding and framing fields generated after lookup cannot be compared here.
pub(super) fn vary_values(
    headers: &HeaderMap,
    service_headers: &HeaderMap,
    request: &HeaderMap,
    lookup: &HeaderMap,
) -> Option<HashMap<HeaderName, Vec<HeaderValue>>> {
    let mut values = HashMap::new();
    for value in headers
        .get_all(header::VARY)
        .iter()
        .chain(service_headers.get_all(header::VARY).iter())
    {
        for field in value.as_bytes().split(|&byte| byte == b',') {
            let field = field.trim_ascii();
            if field.is_empty() {
                continue;
            }
            let name = HeaderName::from_bytes(field).ok()?;
            if matches!(
                name.as_str(),
                "*" | "host"
                    | "via"
                    | "connection"
                    | "content-length"
                    | "transfer-encoding"
                    | "x-forwarded-for"
                    | "x-forwarded-host"
                    | "x-forwarded-proto"
                    | "x-forwarded-port"
                    | "x-forwarded-prefix"
                    | "x-forwarded-path"
                    | "x-real-ip"
                    | "x-kong-request-id"
            ) {
                return None;
            }
            values.entry(name.clone()).or_insert_with(|| {
                request
                    .get_all(&name)
                    .iter()
                    .map(|value| {
                        let mut copy =
                            HeaderValue::from_bytes(value.as_bytes()).expect("valid header value");
                        copy.set_sensitive(value.is_sensitive());
                        copy
                    })
                    .collect()
            });
        }
    }
    vary_matches(&values, lookup).then_some(values)
}

/// Compare each field byte for byte, including repeated values and absence.
pub(super) fn vary_matches(
    vary: &HashMap<HeaderName, Vec<HeaderValue>>,
    headers: &HeaderMap,
) -> bool {
    vary.iter()
        .all(|(name, values)| headers.get_all(name).iter().eq(values.iter()))
}
