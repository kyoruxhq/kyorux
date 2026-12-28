//! Validate the literal authority before URI parsing can normalize it.
use http::{Uri, uri::Authority};
use std::net::IpAddr;

const ABSOLUTE: &str = "must be an absolute URL";

pub(super) fn authority(raw: &str) -> Option<Authority> {
    let a: Authority = raw.parse().ok()?;
    let host = a.host();
    if raw.len() > 300 || raw.contains('@') || matches!(host, "" | "." | "..") {
        return None;
    }
    if host.starts_with('[') {
        host.strip_prefix('[')?
            .strip_suffix(']')?
            .parse::<std::net::Ipv6Addr>()
            .ok()?;
    } else if !host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return None;
    }
    if host.len() != raw.len() && (raw.len() > host.len() + 6 || a.port_u16()? == 0) {
        return None;
    }
    Some(a)
}

pub(super) fn loopback(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host
            .trim_matches(['[', ']'])
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

pub(super) fn provider(s: &str, verify: bool) -> Result<Uri, &'static str> {
    if s.contains('#') {
        return Err("must not contain a fragment");
    }
    if s.bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err("must not contain whitespace or control characters");
    }
    let (scheme, rest) = s.split_once("://").ok_or(ABSOLUTE)?;
    let raw = rest.split(['/', '?']).next().unwrap();
    if raw.contains('@') {
        return Err("must not contain user info");
    }
    let a = authority(raw).ok_or(ABSOLUTE)?;
    if raw.starts_with('[') && rest[raw.len()..].contains(']') {
        return Err(ABSOLUTE);
    }
    if !(scheme.eq_ignore_ascii_case("https")
        || scheme.eq_ignore_ascii_case("http") && !verify && loopback(a.host()))
    {
        return Err(
            "must use https (http is only accepted for loopback hosts with ssl_verify = false)",
        );
    }
    let uri: Uri = s.parse().map_err(|_| ABSOLUTE)?;
    if uri.authority() != Some(&a) {
        return Err(ABSOLUTE);
    }
    Ok(uri)
}

pub(super) fn proxy(s: &str) -> Result<Authority, &'static str> {
    if s.contains(['?', '#', '@', ';']) {
        return Err("must not have user info, a query or a fragment");
    }
    s.strip_prefix("http://").and_then(|r|authority(r.split('/').next()?)).ok_or("must be an http:// URL (the proxy is reached over HTTP; https destinations go through CONNECT)")
}

pub(super) fn canonical_origin(s: &str) -> Result<String, String> {
    let err = "must be an origin such as https://app.example.com (http or https, a port in 1-65535, no path)";
    let lower = s.to_ascii_lowercase();
    let (scheme, rest) = lower.split_once("://").ok_or(err)?;
    let default = match scheme {
        "http" => 80,
        "https" => 443,
        _ => return Err(err.into()),
    };
    let a = authority(rest).ok_or(err)?;
    let host = a.host().strip_suffix('.').unwrap_or(a.host());
    let mut canonical = format!("{scheme}://{host}");
    if let Some(port) = a.port_u16().filter(|p| *p != default) {
        canonical.push_str(&format!(":{port}"));
    }
    Ok(canonical)
}

pub(super) fn origin(s: &str) -> Result<(), String> {
    let canonical = canonical_origin(s)?;
    if canonical != s {
        return Err(format!("must be written as browsers send it: {canonical}"));
    }
    Ok(())
}

pub(super) fn plain(path: &str) -> bool {
    path.starts_with('/')
        && !path.contains("//")
        && !path.split('/').any(|p| matches!(p, "." | ".."))
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/-._~!$&'()*+,=:@".contains(&b))
}
