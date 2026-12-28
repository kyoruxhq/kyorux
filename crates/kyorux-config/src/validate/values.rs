use std::net::Ipv6Addr;
use std::sync::LazyLock;

use kyorux_router::{migrate_legacy_route_path, normalize_uri_path};
use regex::Regex;
use serde_json::Value;

use crate::{Protocol, Uuid};

pub(super) fn uuid(value: &str) -> Option<Uuid> {
    (value.len() == 36)
        .then(|| Uuid::try_parse(value).ok())
        .flatten()
}

pub(super) fn valid_env_prefix(prefix: &str) -> bool {
    !prefix.is_empty()
        && !prefix.as_bytes()[0].is_ascii_digit()
        && prefix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
}

pub(super) fn integer(value: &Value) -> Option<i64> {
    value.as_i64().or_else(|| {
        let number = value.as_f64()?;
        // Kong's Lua numbers also accept representations such as 80.0.
        (number.fract() == 0.0 && number >= i64::MIN as f64 && number < -(i64::MIN as f64))
            .then_some(number as i64)
    })
}

pub(super) fn protocol(value: &str) -> Option<Protocol> {
    Some(match value {
        "http" => Protocol::Http,
        "https" => Protocol::Https,
        "grpc" => Protocol::Grpc,
        "grpcs" => Protocol::Grpcs,
        "tcp" => Protocol::Tcp,
        "tls" => Protocol::Tls,
        "tls_passthrough" => Protocol::TlsPassthrough,
        "udp" => Protocol::Udp,
        _ => return None,
    })
}

pub(super) fn valid_name(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| !byte.is_ascii() || byte.is_ascii_alphanumeric() || b".-_~".contains(&byte))
}

pub(super) fn valid_tag(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| byte >= b' ' && !matches!(byte, b',' | b'/' | 127))
}

pub(super) fn valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && !name.eq_ignore_ascii_case("host")
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

pub(super) fn valid_header_value(value: &str) -> bool {
    value
        .strip_prefix("~*")
        .is_none_or(|pattern| Regex::new(&pattern.to_ascii_lowercase()).is_ok())
}

pub(super) fn valid_host(value: &str, allow_port: bool) -> bool {
    if let Some(bracketed) = value.strip_prefix('[') {
        return bracketed.split_once(']').is_some_and(|(address, suffix)| {
            address.parse::<Ipv6Addr>().is_ok()
                && (suffix.is_empty()
                    || allow_port && suffix.strip_prefix(':').and_then(port_number).is_some())
        });
    }

    if value.matches(':').count() > 1 {
        return value.parse::<Ipv6Addr>().is_ok();
    }

    let host = match value.split_once(':') {
        Some((host, port)) if allow_port && port_number(port).is_some() => host,
        Some(_) => return false,
        None => value,
    };
    if host
        .bytes()
        .all(|byte| byte.is_ascii_digit() || byte == b'.')
    {
        return host.split('.').count() == 4
            && host.split('.').all(|part| {
                part.len() <= 3
                    && part.bytes().all(|byte| byte.is_ascii_digit())
                    && part.parse::<u8>().is_ok()
            });
    }
    let labels = host.strip_suffix('.').unwrap_or(host);
    labels.split('.').all(|label| {
        !label.is_empty()
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    })
}

pub(super) fn valid_route_host(value: &str) -> bool {
    if !value.contains('*') {
        return valid_host(value, true);
    }
    value.matches('*').count() == 1
        && (value.starts_with("*.") || value.ends_with(".*"))
        && valid_host(&value.replace('*', "abc"), true)
}

fn port_number(value: &str) -> Option<u16> {
    if !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

pub(super) fn valid_service_path(path: &str) -> bool {
    !path.contains("//")
        && service_path_chars(path)
        && percent_escapes(path).all(|escape| escape.is_some())
}

fn service_path_chars(path: &str) -> bool {
    path.starts_with('/')
        && path
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".-_~/%:@!$&'()*+,;=".contains(&byte))
}

pub(super) fn route_path(value: Value, legacy: bool, traditional: bool) -> Result<String, String> {
    let Value::String(mut path) = value else {
        return Err("expected a string".to_owned());
    };
    if legacy {
        path = migrate_legacy_route_path(&path)
            .ok_or("route path must decode to UTF-8")?
            .into_owned();
    }
    if path.is_empty() {
        return Err("length must be at least 1".to_owned());
    }
    if !path.starts_with('/') && !path.starts_with("~/") {
        return Err("should start with: / (fixed path) or ~/ (regex path)".to_owned());
    }
    if path.contains("//") {
        return Err("must not have empty segments".to_owned());
    }
    if !traditional && path.contains('\0') {
        return Err("Router Expression failed validation: expected rawstr_char".to_owned());
    }
    if let Some(pattern) = path.strip_prefix('~') {
        if traditional {
            kyorux_router::validate_traditional_path_regex(pattern)?;
            return Ok(path);
        }
        // Kong anchors regex paths and adapts named captures before sending them to ATC.
        if let Err(error) = Regex::new(&format!("^{}", pattern.replace("?<", "?P<"))) {
            let detail = error.to_string();
            let reason = detail.lines().last().unwrap_or(&detail);
            let reason = match reason.strip_prefix("error: ").unwrap_or(reason) {
                "unclosed group" => "missing closing parenthesis",
                "unclosed character class" => "missing terminating ] for character class",
                reason => reason,
            };
            return Err(format!("invalid regex: '{pattern}' ({reason})"));
        }
    } else {
        // Kong's router typedef propagates percent validation only when the
        // path passes the service path character check first.
        if service_path_chars(&path) && percent_escapes(&path).any(|escape| escape.is_none()) {
            static TRIPLETS: LazyLock<Regex> =
                LazyLock::new(|| Regex::new(r"%[[:xdigit:]]{2}").expect("valid triplet pattern"));
            let masked = TRIPLETS.replace_all(&path, "___");
            let invalid = masked
                .split_once('%')
                .map_or("", |(_, tail)| &tail[..tail.len().min(2)]);
            return Err(format!("invalid url-encoded value: '%{invalid}'"));
        }
        let normalized = normalize_uri_path(&path).ok_or("route path must decode to UTF-8")?;
        if normalized != path {
            return Err(format!(
                "non-normalized path, consider use '{normalized}' instead"
            ));
        }
    }
    Ok(path)
}

fn percent_escapes(path: &str) -> impl Iterator<Item = Option<(&str, u8)>> {
    path.match_indices('%').map(|(index, _)| {
        let digits = path.get(index + 1..index + 3)?;
        if !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        let byte = u8::from_str_radix(digits, 16).ok()?;
        Some((digits, byte))
    })
}

pub struct ServiceUrl {
    pub protocol: Protocol,
    pub host: String,
    pub port: u16,
    pub path: Option<String>,
}

pub fn parse_url(url: &str) -> Result<ServiceUrl, &'static str> {
    // LuaSocket returns the original components. A WHATWG parser would normalize
    // case and paths and synthesize a slash for a URL without one.
    let (scheme, address) = if let Some(address) = url.strip_prefix("//") {
        (None, address)
    } else {
        let (scheme, address) = url
            .split_once("://")
            .ok_or("expected an absolute URL or //host")?;
        (Some(scheme), address)
    };
    let (authority, path) = address.find('/').map_or((address, None), |index| {
        let path = address[index..]
            .split([';', '?', '#'])
            .next()
            .unwrap_or_default();
        (&address[..index], Some(path))
    });
    let authority = authority
        .split_once('@')
        .map_or(authority, |(_, host)| host);
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if !port.contains(']') => (
            host,
            Some(port_number(port).ok_or("expected a URL port between 0 and 65535")?),
        ),
        _ => (authority, None),
    };
    if !valid_host(host, false) || (host.contains(':') && !host.starts_with('[')) {
        return Err("expected a valid URL host");
    }
    let protocol = match scheme {
        Some(scheme) => protocol(scheme).ok_or("unsupported service URL protocol")?,
        None if port == Some(443) => Protocol::Https,
        None => Protocol::Http,
    };
    if path.is_some_and(|path| !valid_service_path(path)) {
        return Err("expected an RFC 3986 URL path without empty segments");
    }
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    Ok(ServiceUrl {
        protocol,
        host: host.to_owned(),
        port: port.unwrap_or(if protocol == Protocol::Https { 443 } else { 80 }),
        path: path.map(str::to_owned),
    })
}
