use std::borrow::Cow;

use http::HeaderValue;
use regex::bytes::{Regex, RegexBuilder};
use regex_syntax::ast::parse::Parser;

use crate::http_util::has_unsupported_repetition;

const WILDCARD: HeaderValue = HeaderValue::from_static("*");

pub(super) enum Origins {
    Any,
    Fixed(HeaderValue),
    List(Vec<OriginMatcher>),
}

impl Origins {
    pub fn new(entries: Vec<OriginMatcher>) -> Self {
        match entries.as_slice() {
            [] | [OriginMatcher::Wildcard] => Self::Any,
            [OriginMatcher::Literal { original, .. }] => Self::Fixed(original.clone()),
            _ => Self::List(entries),
        }
    }

    pub fn resolve(&self, origin: Option<&HeaderValue>) -> (bool, Option<HeaderValue>) {
        match self {
            Self::Any => (true, Some(WILDCARD)),
            Self::Fixed(origin) => (false, Some(origin.clone())),
            Self::List(entries) => {
                let Some(origin) = origin else {
                    return (false, None);
                };
                if entries
                    .iter()
                    .any(|entry| matches!(entry, OriginMatcher::Wildcard))
                {
                    return (true, Some(WILDCARD));
                }
                let (domain, host) = normalize_origin(origin.as_bytes());
                let matched = entries.iter().any(|entry| entry.matches(&domain, host));
                (
                    false,
                    matched.then(|| {
                        HeaderValue::from_bytes(&domain).expect("normalized request header value")
                    }),
                )
            }
        }
    }
}

pub(super) enum OriginMatcher {
    Wildcard,
    Literal {
        original: HeaderValue,
        domain: Vec<u8>,
    },
    Regex {
        regex: Regex,
        by_host: bool,
    },
}

impl OriginMatcher {
    pub fn parse(entry: &str) -> Result<Self, String> {
        if entry.is_empty() {
            return Err("length must be at least 1".into());
        }
        if entry == "*" {
            return Ok(Self::Wildcard);
        }
        if entry.len() > 8192 {
            return Err("origin pattern exceeds 8192 bytes".into());
        }
        // Kong's schema checks all entries as regexes, including literals.
        let invalid = || format!("'{entry}' is not a valid regex");
        let ast = Parser::new().parse(entry).map_err(|_| invalid())?;
        if has_unsupported_repetition(&ast) {
            return Err(invalid());
        }
        let compile = |pattern: &str| {
            RegexBuilder::new(pattern)
                .unicode(false)
                .build()
                .map_err(|_| invalid())
        };
        compile(entry)?;

        if entry
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".:/-".contains(&b))
        {
            return Ok(Self::Literal {
                original: HeaderValue::from_str(entry).expect("ASCII literal origin"),
                domain: normalize_origin(entry.as_bytes()).0.into_owned(),
            });
        }

        let by_host = !entry.contains(':');
        let regex = compile(&format!(r"\A(?:{entry})\z"))?;
        Ok(Self::Regex { regex, by_host })
    }

    fn matches(&self, domain: &[u8], host: &[u8]) -> bool {
        match self {
            Self::Wildcard => true,
            Self::Literal {
                domain: literal, ..
            } => domain == literal,
            Self::Regex { regex, by_host } => {
                let subject = if *by_host { host } else { domain };
                // ngx.re's 'a' option anchors the entire search at offset zero.
                regex.find(subject).is_some_and(|m| m.start() == 0)
            }
        }
    }
}

// The authority rules in LuaSocket's socket.url.parse preserve case and strip
// userinfo, brackets, path and fragment when an authority supplies a host.
fn normalize_origin(origin: &[u8]) -> (Cow<'_, [u8]>, &[u8]) {
    let before_fragment = origin.split(|&b| b == b'#').next().unwrap();
    let mut scheme = &b""[..];
    let mut rest = before_fragment;
    if let Some(colon) = rest.iter().position(|&b| b == b':') {
        let candidate = &rest[..colon];
        if candidate.first().is_some_and(u8::is_ascii_alphanumeric)
            && candidate
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(b))
        {
            scheme = candidate;
            rest = &rest[colon + 1..];
        }
    }
    let Some(rest) = rest.strip_prefix(b"//") else {
        return (Cow::Borrowed(origin), origin);
    };
    let authority = rest.split(|&b| b == b'/').next().unwrap();
    let authority = match authority.iter().position(|&b| b == b'@') {
        Some(at) => &authority[at + 1..],
        None => authority,
    };
    let (host, port) = match authority.iter().rposition(|&b| b == b':') {
        Some(colon) if !authority[colon + 1..].contains(&b']') => {
            (&authority[..colon], Some(&authority[colon + 1..]))
        }
        _ => (authority, None),
    };
    if host.is_empty() {
        return (Cow::Borrowed(origin), origin);
    }
    let host = match host {
        [b'[', inner @ .., b']'] if !inner.is_empty() => inner,
        _ => host,
    };
    let mut domain = Vec::new();
    if !scheme.is_empty() {
        domain.extend_from_slice(scheme);
        domain.extend_from_slice(b"://");
    }
    domain.extend_from_slice(host);
    if let Some(port) = port
        && !matches!((scheme, port), (b"http", b"80") | (b"https", b"443"))
    {
        domain.push(b':');
        domain.extend_from_slice(port);
    }
    (Cow::Owned(domain), host)
}
