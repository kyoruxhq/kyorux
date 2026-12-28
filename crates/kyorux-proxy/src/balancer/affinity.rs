use std::borrow::Cow;
use std::collections::HashMap;
use std::net::IpAddr;

use http::{HeaderMap, HeaderValue, header};
use kyorux_config::{HashInput, Upstream, Uuid};
use kyorux_pdk::HttpCtx;
use xxhash_rust::xxh32::xxh32;

#[derive(Default)]
pub(crate) struct Affinity {
    pub(crate) hash: u32,
    cookie: Option<HeaderValue>,
}

impl Affinity {
    pub(crate) fn new(
        config: &Upstream,
        headers: &HeaderMap,
        raw_target: &[u8],
        ip: IpAddr,
        pdk: Option<&HttpCtx>,
        captures: Option<&HashMap<String, String>>,
        max_args: usize,
    ) -> Self {
        let mut cookie = None;
        let query_start = raw_target
            .iter()
            .position(|&b| b == b'?')
            .unwrap_or(raw_target.len());
        let (headers, query) = if let Some(pdk) = pdk {
            (
                &pdk.upstream.headers,
                pdk.upstream.raw_query.as_deref().map(str::as_bytes),
            )
        } else {
            (headers, raw_target.get(query_start + 1..))
        };
        let hash_input = [&config.hash_on, &config.hash_fallback]
            .into_iter()
            .find_map(|input| match input {
                HashInput::None => None,
                HashInput::Consumer => {
                    let client = &pdk?.client;
                    let id = client
                        .consumer()
                        .map(|c| &c.id)
                        .or_else(|| client.credential().map(|c| &c.id))?;
                    Some(id.as_bytes().to_vec())
                }
                HashInput::Ip => Some(ip.to_string().into_bytes()),
                HashInput::Header(name) => {
                    let mut values = headers.get_all(name).iter();
                    let mut key = values.next()?.as_bytes().to_vec();
                    let separator: &[u8] = if name == "cookie" { b"; " } else { b", " };
                    for value in values {
                        key.extend_from_slice(separator);
                        key.extend_from_slice(value.as_bytes());
                    }
                    Some(key)
                }
                HashInput::Cookie { name, path } => {
                    for header in headers.get_all(header::COOKIE) {
                        if let Some(value) =
                            header.as_bytes().split(|&b| b == b';').find_map(|part| {
                                let part = part.trim_ascii_start();
                                let equal = part.iter().position(|&b| b == b'=')?;
                                part[..equal]
                                    .trim_ascii_end()
                                    .eq_ignore_ascii_case(name.as_bytes())
                                    .then(|| part[equal + 1..].trim_ascii_start().to_vec())
                            })
                        {
                            return Some(value);
                        }
                    }
                    let id = Uuid::new_v4().to_string();
                    cookie = HeaderValue::from_str(&format!(
                        "{name}={id}; Path={path}; Same-Site=Lax; HttpOnly"
                    ))
                    .ok();
                    Some(id.into_bytes())
                }
                HashInput::Path => Some(nginx_path(&raw_target[..query_start])),
                HashInput::QueryArg(name) => query_value(query?, name.as_bytes(), max_args),
                HashInput::UriCapture(name) => Some(captures?.get(name)?.as_bytes().to_vec()),
            });
        Self {
            hash: xxh32(hash_input.as_deref().unwrap_or_default(), 0),
            cookie,
        }
    }

    pub(crate) fn apply_cookie(&mut self, headers: &mut HeaderMap) {
        let Some(cookie) = self.cookie.take() else {
            return;
        };
        let prefix = cookie
            .as_bytes()
            .split_inclusive(|&b| b == b'=')
            .next()
            .unwrap();
        let mut existing = headers.get_all(header::SET_COOKIE).iter();
        if let Some(index) = existing.position(|value| value.as_bytes().starts_with(prefix)) {
            let mut values: Vec<_> = headers
                .get_all(header::SET_COOKIE)
                .iter()
                .cloned()
                .collect();
            values[index] = cookie;
            headers.remove(header::SET_COOKIE);
            for value in values {
                headers.append(header::SET_COOKIE, value);
            }
        } else {
            headers.append(header::SET_COOKIE, cookie);
        }
    }
}

fn query_value(query: &[u8], name: &[u8], max_args: usize) -> Option<Vec<u8>> {
    let mut values = Vec::new();
    for field in query
        .split(|&b| b == b'&')
        .filter(|field| !field.is_empty())
        .take(max_args)
    {
        let (key, value) = match field.iter().position(|&b| b == b'=') {
            Some(i) => (&field[..i], decode(&field[i + 1..], true)),
            None => (field, Cow::Borrowed(b"true".as_slice())),
        };
        if !key.is_empty() && decode(key, true).as_ref() == name {
            values.push(value);
        }
    }
    if values.is_empty() {
        return None;
    }
    values.sort_unstable();
    Some(values.join(&b','))
}

fn nginx_path(path: &[u8]) -> Vec<u8> {
    let decoded = decode(path, false);
    let mut segments = Vec::new();
    for segment in decoded.split(|&b| b == b'/') {
        match segment {
            b"" | b"." => {}
            b".." => {
                segments.pop();
            }
            _ => segments.push(segment),
        }
    }
    let mut path = vec![b'/'];
    path.extend(segments.join(&b'/'));
    if !segments.is_empty()
        && [b"/".as_slice(), b"/.", b"/.."]
            .iter()
            .any(|suffix| decoded.ends_with(suffix))
    {
        path.push(b'/');
    }
    path
}

fn decode(input: &[u8], query: bool) -> Cow<'_, [u8]> {
    if !input.contains(&b'%') && !(query && input.contains(&b'+')) {
        return Cow::Borrowed(input);
    }
    let mut decoded = Vec::with_capacity(input.len());
    let mut rest = input;
    while let Some((&first, tail)) = rest.split_first() {
        if let [b'%', high, low, suffix @ ..] = rest
            && let Some(high) = char::from(*high).to_digit(16)
            && let Some(low) = char::from(*low).to_digit(16)
        {
            decoded.push((high * 16 + low) as u8);
            rest = suffix;
        } else {
            decoded.push(if query && first == b'+' { b' ' } else { first });
            rest = tail;
        }
    }
    Cow::Owned(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use kyorux_config::Config;

    #[test]
    fn hash_fallback_matches_kong_query_and_header_normalization() {
        let config = Config::parse(
            r#"
_format_version: '3.0'
upstreams:
  - name: pool.test
    hash_on: header
    hash_on_header: X-Key
    hash_fallback: query_arg
    hash_fallback_query_arg: key
"#,
        )
        .unwrap();
        let config = &config.upstreams()[0];
        let ip = "127.0.0.1".parse().unwrap();
        let mut headers = HeaderMap::new();
        assert_eq!(
            Affinity::new(
                config,
                &headers,
                b"/?key=z&ignored=1&key=a+b&key",
                ip,
                None,
                None,
                100
            )
            .hash,
            xxh32(b"a b,true,z", 0)
        );
        headers.append("x-key", HeaderValue::from_static("alpha"));
        headers.append("x-key", HeaderValue::from_static("beta"));
        assert_eq!(
            Affinity::new(config, &headers, b"/?key=fallback", ip, None, None, 100).hash,
            xxh32(b"alpha, beta", 0)
        );
        assert_eq!(nginx_path(b"/a/%2e%2e/b%2fc/."), b"/b/c/");
    }
}
