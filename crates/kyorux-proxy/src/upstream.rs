//! Upstream request construction: URI escaping and the headers nginx sets
//! in kyorux-gateway `kong/templates/nginx_kong.lua` from the values
//! computed in `kong/runloop/handler.lua` (access.before).

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt::Write;
use std::net::IpAddr;

use bytes::BytesMut;
use http::{HeaderMap, HeaderName, HeaderValue, Method, header};
use pingora_error::Result;
use pingora_http::RequestHeader;

/// `kong.tools.uri.escape`: percent-encodes bytes outside
/// `!#$&'()*+,/:;=?@[]A-Za-z0-9-_.~%`.
pub fn escape(uri: &[u8]) -> Cow<'_, str> {
    fn allowed(b: u8) -> bool {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b'/'
                    | b':'
                    | b';'
                    | b'='
                    | b'?'
                    | b'@'
                    | b'['
                    | b']'
                    | b'-'
                    | b'_'
                    | b'.'
                    | b'~'
                    | b'%'
            )
    }

    if uri.iter().copied().all(allowed) {
        return Cow::Borrowed(std::str::from_utf8(uri).expect("allowed bytes are ASCII"));
    }
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(uri.len());
    for &b in uri {
        if allowed(b) {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[usize::from(b >> 4)] as char);
            out.push(HEX[usize::from(b & 0x0f)] as char);
        }
    }
    Cow::Owned(out)
}

pub(crate) const VIA: &str = "1.1 kong/3.9.4";

pub struct Forwarded<'a> {
    pub client_ip: IpAddr,
    pub peer_ip: IpAddr,
    pub scheme: &'static str,
    /// `$host`: Host header without port, lowercased.
    pub host: &'a str,
    pub port: u16,
    /// Request path, without query.
    pub path: &'a str,
    /// Matched path when `strip_path` is on and it is not `/`.
    pub prefix: Option<&'a str>,
    pub upstream_host: Option<&'a str>,
    pub request_id: Option<&'a str>,
    pub trusted_headers: Option<&'a HeaderMap>,
}

const X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
const X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");
const X_FORWARDED_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");
const X_FORWARDED_PORT: HeaderName = HeaderName::from_static("x-forwarded-port");
const X_FORWARDED_PATH: HeaderName = HeaderName::from_static("x-forwarded-path");
const X_FORWARDED_PREFIX: HeaderName = HeaderName::from_static("x-forwarded-prefix");
const X_REAL_IP: HeaderName = HeaderName::from_static("x-real-ip");
const X_KONG_REQUEST_ID: HeaderName = HeaderName::from_static("x-kong-request-id");

/// Clones of the value share its buffer.
fn ip_value(ip: IpAddr) -> HeaderValue {
    let mut text = BytesMut::with_capacity(39);
    write!(text, "{ip}").expect("BytesMut grows");
    HeaderValue::from_maybe_shared(text.freeze()).expect("an IP address is a valid header value")
}

/// Final upstream headers: plugin-mutated client headers, minus hop-by-hop,
/// plus the proxy headers. Values set by nginx replace client values.
pub fn build_request(
    original: &mut RequestHeader,
    method: Method,
    target: &[u8],
    headers: &HeaderMap,
    overrides: Option<&HashMap<HeaderName, String>>,
    f: &Forwarded<'_>,
) -> Result<()> {
    let forwarded = |name: HeaderName| headers.get(name)?.to_str().ok();
    let nonempty = |value: &str| {
        (!value.is_empty())
            .then(|| HeaderValue::from_str(value).ok())
            .flatten()
    };
    let ip = ip_value(f.client_ip);
    let xff = match forwarded(X_FORWARDED_FOR) {
        Some(prev) => nonempty(&format!("{prev}, {}", f.peer_ip)),
        None => Some(ip.clone()),
    };
    let via = match forwarded(header::VIA) {
        Some(prev) => nonempty(&format!("{prev}, {VIA}")),
        None => Some(HeaderValue::from_static(VIA)),
    };

    let mut proxy_headers = [
        ((header::VIA, "via"), via),
        ((header::HOST, "Host"), f.upstream_host.and_then(nonempty)),
        (
            (header::CONNECTION, "Connection"),
            Some(HeaderValue::from_static("keep-alive")),
        ),
        ((X_FORWARDED_FOR, "x-forwarded-for"), xff),
        (
            (X_FORWARDED_PROTO, "x-forwarded-proto"),
            Some(HeaderValue::from_static(f.scheme)),
        ),
        ((X_FORWARDED_HOST, "x-forwarded-host"), nonempty(f.host)),
        (
            (X_FORWARDED_PORT, "x-forwarded-port"),
            Some(HeaderValue::from(f.port)),
        ),
        ((X_FORWARDED_PATH, "x-forwarded-path"), nonempty(f.path)),
        (
            (X_FORWARDED_PREFIX, "x-forwarded-prefix"),
            f.prefix.and_then(nonempty),
        ),
        ((X_REAL_IP, "x-real-ip"), Some(ip)),
    ];
    if let Some(trusted) = f.trusted_headers {
        for ((name, _), value) in &mut proxy_headers[4..9] {
            if let Some(incoming) = trusted.get(&*name) {
                *value = Some(incoming.clone());
            }
        }
    }
    let size = Some(headers.len() + proxy_headers.len());
    let mut request = if original.has_case() {
        RequestHeader::build(method, target, size)?
    } else {
        RequestHeader::build_no_case(method, target, size)?
    };
    // Walk Pingora's paired maps once. Keep small requests on the stack
    // and use the last spelling for repeated names in either representation.
    let original_names = original
        .headers
        .iter()
        .zip(original.case_header_iter())
        .map(|((name, _), (spelling, _))| (name, spelling));
    let mut small = [None; 8];
    let spelling_map = if original.has_case() && original.headers.len() > small.len() {
        Some(original_names.collect::<HashMap<_, _>>())
    } else {
        for (slot, pair) in small.iter_mut().zip(original_names) {
            *slot = Some(pair);
        }
        None
    };
    let mut append =
        |name: &HeaderName, value: HeaderValue, default_case: Option<&'static str>| -> Result<()> {
            if let Some(spelling) = overrides.and_then(|names| names.get(name)) {
                request.append_header(spelling.clone(), value)?;
            } else if let Some(spelling) = match &spelling_map {
                Some(map) => map.get(name).copied(),
                None => small
                    .iter()
                    .map_while(|&pair| pair)
                    .filter_map(|(original, spelling)| (original == name).then_some(spelling))
                    .last(),
            } {
                request.append_header(spelling.clone(), value)?;
            } else if let Some(spelling) = default_case {
                request.append_header(spelling, value)?;
            } else {
                request.append_header(name, value)?;
            }
            Ok(())
        };
    for (name, value) in headers {
        if !kyorux_pdk::HOP_BY_HOP_HEADERS.contains(&name.as_str())
            && !(f.request_id.is_some() && name == "x-kong-request-id")
            && !proxy_headers.iter().any(|((proxy, _), _)| proxy == name)
        {
            append(name, value.clone(), None)?;
        }
    }
    for ((name, spelling), value) in proxy_headers {
        // Empty nginx variables mean the header is not sent at all.
        if let Some(value) = value {
            append(&name, value, Some(spelling))?;
        }
    }
    if let Some(value) = f.request_id.and_then(nonempty) {
        append(&X_KONG_REQUEST_ID, value, Some("x-kong-request-id"))?;
    }
    request.set_version(original.version);
    request.set_send_end_stream(original.send_end_stream().unwrap_or(true));
    *request.extensions_mut() = std::mem::take(original.extensions_mut());
    *original = request;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_matches_kong_pattern() {
        assert_eq!(escape("/a b/ü/%2F/~x".as_bytes()), "/a%20b/%C3%BC/%2F/~x");
        assert_eq!(escape(b"/!#$&'()*+,/:;=?@[]"), "/!#$&'()*+,/:;=?@[]");
    }

    #[test]
    fn proxy_headers_replace_and_strip_hop_by_hop() {
        let mut h = HeaderMap::new();
        h.insert("connection", "close, X-Plugin-Value".parse().unwrap());
        h.insert("x-plugin-value", "generated".parse().unwrap());
        h.insert("keep-alive", "timeout=5".parse().unwrap());
        h.insert("x-forwarded-for", "1.2.3.4".parse().unwrap());
        h.insert("x-forwarded-host", "spoofed".parse().unwrap());
        h.insert("host", "client.example".parse().unwrap());
        h.insert("via", "1.1 edge".parse().unwrap());
        h.append("x-kept", "first".parse().unwrap());
        h.append("x-kept", "second".parse().unwrap());
        let mut request = RequestHeader::build(Method::GET, b"/", None).unwrap();
        request.append_header("X-Kept", "first").unwrap();
        request.append_header("X-Kept", "second").unwrap();
        let overrides = HashMap::from([(HeaderName::from_static("x-real-ip"), "X-Real-IP".into())]);
        build_request(
            &mut request,
            Method::GET,
            b"/a",
            &h,
            Some(&overrides),
            &Forwarded {
                client_ip: "10.0.0.1".parse().unwrap(),
                peer_ip: "10.0.0.1".parse().unwrap(),
                scheme: "http",
                host: "client.example",
                port: 8000,
                path: "/a",
                prefix: None,
                upstream_host: Some("backend:8080"),
                request_id: Some("rid"),
                trusted_headers: None,
            },
        )
        .unwrap();
        let out = &request.headers;
        assert_eq!(out["x-plugin-value"], "generated");
        assert!(out.get("keep-alive").is_none());
        assert!(out.get("x-forwarded-prefix").is_none());
        assert_eq!(out["connection"], "keep-alive");
        assert_eq!(out["host"], "backend:8080");
        assert_eq!(out["x-forwarded-for"], "1.2.3.4, 10.0.0.1");
        assert_eq!(out["x-forwarded-host"], "client.example");
        assert_eq!(
            out["via"].to_str().unwrap(),
            format!("1.1 edge, 1.1 kong/{}", kyorux_plugins::KONG_VERSION)
        );
        assert_eq!(out["x-kong-request-id"], "rid");
        let kept: Vec<_> = request
            .case_header_iter()
            .filter_map(|(name, value)| (name.as_slice() == b"X-Kept").then_some(value))
            .collect();
        assert_eq!(kept, ["first", "second"]);
        assert!(
            request
                .case_header_iter()
                .any(|(name, _)| name.as_slice() == b"X-Real-IP")
        );
    }
}
