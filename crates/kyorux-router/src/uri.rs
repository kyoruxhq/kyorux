use std::borrow::Cow;

const RESERVED: &[u8] = b"!*'();:@&=+$,/?%#[]";

/// Normalize an incoming request path using the Kong router rules.
pub fn normalize(path: &str) -> Option<Cow<'_, str>> {
    let path = path.split_once('?').map_or(path, |(path, _)| path);
    if path == "*" {
        return Some(Cow::Borrowed(path));
    }
    if !path.starts_with('/') {
        return None;
    }

    normalize_uri_path(path)
}

/// Normalize a URI path, merging repeated slashes and removing dot segments.
/// The caller supplies the path without any query string.
pub fn normalize_uri_path(path: &str) -> Option<Cow<'_, str>> {
    let path = if path.contains('%') {
        Cow::Owned(decode(path, false)?)
    } else {
        Cow::Borrowed(path)
    };
    if !path.contains('.') && !path.contains("//") {
        return Some(path);
    }

    let mut segments = Vec::new();
    let mut remaining = path.as_ref();
    while !remaining.is_empty() {
        if matches!(remaining, "." | "..") {
            break;
        }
        if remaining == "/." {
            segments.push("/");
            break;
        }
        if remaining == "/.." {
            segments.pop();
            segments.push("/");
            break;
        }
        if let Some(rest) = remaining
            .strip_prefix("./")
            .or_else(|| remaining.strip_prefix("../"))
        {
            remaining = rest;
        } else if remaining.starts_with("/../") {
            segments.pop();
            remaining = &remaining[3..];
        } else if remaining.starts_with("/./") {
            remaining = &remaining[2..];
        } else if remaining.starts_with("//") {
            remaining = &remaining[1..];
        } else {
            let end = remaining.as_bytes()[1..]
                .iter()
                .position(|byte| *byte == b'/')
                .map_or(remaining.len(), |index| index + 1);
            segments.push(&remaining[..end]);
            remaining = &remaining[end..];
        }
    }
    Some(Cow::Owned(segments.concat()))
}

/// Convert an implicit prefix or regex path from Kong's pre-3.0 format.
pub fn migrate_legacy_route_path(path: &str) -> Option<Cow<'_, str>> {
    if path
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b".-_~/%".contains(&byte))
    {
        return normalize_uri_path(path);
    }
    Some(Cow::Owned(format!("~{}", decode(path, true)?)))
}

fn decode(path: &str, regex: bool) -> Option<String> {
    let mut output = Vec::with_capacity(path.len());
    let mut bytes = path.as_bytes();
    while let Some((&first, rest)) = bytes.split_first() {
        if let [b'%', high, low, rest @ ..] = bytes
            && let Some(high) = char::from(*high).to_digit(16)
            && let Some(low) = char::from(*low).to_digit(16)
        {
            let decoded = (high * 16 + low) as u8;
            if RESERVED.contains(&decoded) {
                output.extend([
                    b'%',
                    bytes[1].to_ascii_uppercase(),
                    bytes[2].to_ascii_uppercase(),
                ]);
            } else {
                if regex && b".^-{}\\|".contains(&decoded) {
                    output.push(b'\\');
                }
                output.push(decoded);
            }
            bytes = rest;
        } else {
            output.push(first);
            bytes = rest;
        }
    }
    String::from_utf8(output).ok()
}

pub(crate) fn upstream_path(base: &str, request: &str, postfix: &str, strip_path: bool) -> String {
    let base_without_slash = base.strip_suffix('/');
    if !strip_path {
        return if base_without_slash.is_some() {
            format!("{base}{}", &request[1..])
        } else if request == "/" {
            base.into()
        } else {
            format!("{base}{request}")
        };
    }

    let postfix = sanitize_postfix(postfix);
    if postfix.is_empty() {
        return match base_without_slash {
            Some(base_without_slash) if base != "/" && !request.ends_with('/') => {
                base_without_slash.into()
            }
            None if request.len() > 1 && request.ends_with('/') => format!("{base}/"),
            _ => base.into(),
        };
    }

    let base = base_without_slash.unwrap_or(base);
    if postfix.starts_with('/') {
        format!("{base}{postfix}")
    } else {
        format!("{base}/{postfix}")
    }
}

pub(crate) fn upstream_path_v1(
    base: &str,
    request: &str,
    postfix: &str,
    strip_path: bool,
) -> String {
    if !strip_path {
        return format!("{base}{}", &request[1..]);
    }
    let postfix = sanitize_postfix(postfix);
    let base = if postfix.starts_with('/') {
        base.strip_suffix('/').unwrap_or(base)
    } else {
        base
    };
    format!("{base}{postfix}")
}

fn sanitize_postfix(postfix: &str) -> &str {
    match postfix {
        "." | ".." => "",
        _ => postfix
            .strip_prefix("./")
            .or_else(|| postfix.strip_prefix("../"))
            .unwrap_or(postfix),
    }
}
