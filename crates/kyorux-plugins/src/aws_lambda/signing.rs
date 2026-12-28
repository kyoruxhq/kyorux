use std::fmt::Write;

use bytes::Bytes;
use http::{HeaderValue, Request, header};
use openssl::{error::ErrorStack, hash::MessageDigest, pkey::PKey, sha::sha256, sign::Signer};
use percent_encoding::percent_decode_str;
use time::OffsetDateTime;

use crate::serverless::uri_encode;

use super::credentials::Credentials;

const ALGORITHM: &str = "AWS4-HMAC-SHA256";

pub(crate) fn sign(
    request: &mut Request<Bytes>,
    credentials: &Credentials,
    region: &str,
    service: &str,
    now: OffsetDateTime,
) -> Option<()> {
    let date = format!(
        "{:04}{:02}{:02}",
        now.year(),
        u8::from(now.month()),
        now.day()
    );
    let timestamp = format!(
        "{date}T{:02}{:02}{:02}Z",
        now.hour(),
        now.minute(),
        now.second()
    );
    let authority = request.uri().authority()?.as_str().parse().ok()?;
    let headers = request.headers_mut();
    headers.insert(header::HOST, authority);
    headers.insert("x-amz-date", timestamp.parse().ok()?);
    if let Some(token) = &credentials.token {
        headers.insert("x-amz-security-token", sensitive(token)?);
    }

    let mut names: Vec<_> = headers.keys().collect();
    names.sort_unstable_by_key(|name| name.as_str());
    let signed_headers = names
        .iter()
        .map(|name| name.as_str())
        .collect::<Vec<_>>()
        .join(";");
    let mut canonical_headers = String::new();
    for name in names {
        let values = headers
            .get_all(name)
            .iter()
            .map(|value| {
                value
                    .to_str()
                    .ok()
                    .map(|v| v.split_ascii_whitespace().collect::<Vec<_>>().join(" "))
            })
            .collect::<Option<Vec<_>>>()?;
        writeln!(canonical_headers, "{name}:{}", values.join(",")).ok()?;
    }

    let path = canonical_path(request.uri().path());
    let query = canonical_query(request.uri().query().unwrap_or(""));
    let payload_hash = hex(&sha256(request.body()));
    let canonical = format!(
        "{}\n{path}\n{query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}",
        request.method()
    );
    let scope = format!("{date}/{region}/{service}/aws4_request");
    let to_sign = format!(
        "{ALGORITHM}\n{timestamp}\n{scope}\n{}",
        hex(&sha256(canonical.as_bytes()))
    );
    let key = hmac(format!("AWS4{}", credentials.secret).as_bytes(), &date).ok()?;
    let key = hmac(&key, region).ok()?;
    let key = hmac(&key, service).ok()?;
    let key = hmac(&key, "aws4_request").ok()?;
    let signature = hex(&hmac(&key, &to_sign).ok()?);
    let auth = format!(
        "{ALGORITHM} Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
        credentials.key
    );
    request
        .headers_mut()
        .insert(header::AUTHORIZATION, sensitive(&auth)?);
    Some(())
}

pub(crate) fn sensitive(value: &str) -> Option<HeaderValue> {
    let mut value = HeaderValue::from_str(value).ok()?;
    value.set_sensitive(true);
    Some(value)
}

fn canonical_path(path: &str) -> String {
    let mut out = String::new();
    for part in path.split('/').filter(|part| !part.is_empty()) {
        match part {
            "." => {}
            ".." => out.truncate(out.rfind('/').unwrap_or(0)),
            _ => {
                out.push('/');
                out.push_str(&encoded_component(part));
            }
        }
    }
    if out.is_empty() || path.ends_with('/') {
        out.push('/');
    }
    out
}

fn canonical_query(query: &str) -> String {
    let mut pairs: Vec<_> = query
        .split('&')
        .filter(|q| !q.is_empty())
        .map(|pair| {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            (encoded_component(key), encoded_component(value))
        })
        .collect();
    pairs.sort_unstable();
    pairs
        .into_iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>()
        .join("&")
}

fn encoded_component(value: &str) -> String {
    uri_encode(&percent_decode_str(value).collect::<Vec<_>>())
}

fn hmac(key: &[u8], data: &str) -> Result<Vec<u8>, ErrorStack> {
    let key = PKey::hmac(key)?;
    Signer::new(MessageDigest::sha256(), &key)?.sign_oneshot_to_vec(data.as_bytes())
}

fn hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(text, "{byte:02x}").expect("writing to a String");
    }
    text
}
