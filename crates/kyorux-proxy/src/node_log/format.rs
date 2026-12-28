use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::HashMap;
use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use base64::Engine;
use http::{HeaderName, Version, header};
use time::OffsetDateTime;
use uuid::Uuid;

use super::{HttpRecord, ListenerLog, StreamRecord, writer::MAX_LINE};

const COMBINED: &str = "$remote_addr - $remote_user [$time_local] \"$request\" $status $body_bytes_sent \"$http_referer\" \"$http_user_agent\"";
const KONG_PREFIX: &str = "$remote_addr - $remote_user [$time_local] ";
const KONG_SUFFIX: &str = "$status $body_bytes_sent \"$http_referer\" \"$http_user_agent\" kong_request_id: \"$kong_request_id\"";
const ADMIN: &str = "$remote_addr - $remote_user [$time_local] \"$request_method $kyorux_admin_route $server_protocol\" $status $body_bytes_sent \"$http_user_agent\" request_id: \"$request_id\"";
const BASIC: &str =
    "$remote_addr [$time_local] $protocol $status $bytes_sent $bytes_received $session_time";

#[derive(Clone, Copy)]
enum Escape {
    Default,
    Json,
    None,
}

#[derive(Clone)]
pub struct Format {
    parts: Arc<[Part]>,
    escape: Escape,
}

enum Part {
    Literal(String),
    Variable(Variable),
}

enum Variable {
    RemoteAddr,
    RemoteUser,
    TimeLocal,
    Request,
    RequestMethod,
    RequestUri,
    Uri,
    Args,
    ServerProtocol,
    Status,
    BodyBytesSent,
    BytesSent,
    BytesReceived,
    RequestId,
    KongRequestId,
    AdminRoute,
    Protocol,
    Time,
    UpstreamAddr,
    UpstreamStatus,
    UpstreamResponseTime,
    UpstreamConnectTime,
    UpstreamHeaderTime,
    Header(HeaderName),
}

impl Format {
    pub fn declaration(value: &str, stream: bool) -> Result<(String, Self)> {
        let words = directive_words(value.trim_end().trim_end_matches(';'))?;
        let (name, parts) = words.split_first().context("missing log format name")?;
        let reserved = if stream {
            name == "basic"
        } else {
            matches!(
                name.as_str(),
                "combined" | "kong_log_format" | "kyorux_admin_log_format"
            )
        };
        ensure!(!reserved, "duplicate log format '{name}'");
        let (escape, parts) = match parts.split_first() {
            Some((word, remaining)) if word.starts_with("escape=") => {
                let escape = match word.as_str() {
                    "escape=default" => Escape::Default,
                    "escape=json" => Escape::Json,
                    "escape=none" => Escape::None,
                    _ => bail!("invalid log format option '{word}'"),
                };
                (escape, remaining)
            }
            _ => (Escape::Default, parts),
        };
        ensure!(!parts.is_empty(), "missing log format string");
        Ok((
            name.clone(),
            Self::compile(&parts.concat(), escape, stream)?,
        ))
    }

    pub(super) fn for_listener(
        listener: ListenerLog,
        name: Option<&str>,
        query: bool,
        custom: &HashMap<String, Self>,
    ) -> Result<Self> {
        let stream = matches!(listener, ListenerLog::Stream);
        let format = match (listener, name) {
            (ListenerLog::Stream, Some("basic")) => BASIC,
            (ListenerLog::Stream, None) => bail!("stream access log requires a format name"),
            (_, Some("combined")) if !stream => COMBINED,
            (ListenerLog::Status, None) => COMBINED,
            (ListenerLog::Admin, None) => ADMIN,
            (ListenerLog::Proxy, None) | (_, Some("kong_log_format")) if !stream => {
                let request = if query {
                    "$request"
                } else {
                    "$request_method $uri $server_protocol"
                };
                return Self::compile(
                    &format!("{KONG_PREFIX}\"{request}\" {KONG_SUFFIX}"),
                    Escape::Default,
                    false,
                );
            }
            (_, Some("kyorux_admin_log_format")) if !stream => ADMIN,
            (_, Some(name)) => {
                return custom
                    .get(name)
                    .cloned()
                    .with_context(|| format!("unknown log format '{name}'"));
            }
            (ListenerLog::Proxy, None) => unreachable!(),
        };
        Self::compile(format, Escape::Default, stream)
    }

    fn compile(mut input: &str, escape: Escape, stream: bool) -> Result<Self> {
        let mut parts = Vec::new();
        while let Some(dollar) = input.find('$') {
            if dollar > 0 {
                parts.push(Part::Literal(input[..dollar].into()));
            }
            let rest = &input[dollar + 1..];
            let (name, remainder) = if let Some(braced) = rest.strip_prefix('{') {
                braced
                    .split_once('}')
                    .context("unterminated log format variable")?
            } else {
                let end = rest
                    .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .unwrap_or(rest.len());
                rest.split_at(end)
            };
            parts.push(Part::Variable(Variable::parse(name, stream)?));
            input = remainder;
        }
        if !input.is_empty() {
            parts.push(Part::Literal(input.into()));
        }
        Ok(Self {
            parts: parts.into(),
            escape,
        })
    }

    fn render(&self, mut variable: impl FnMut(&mut Vec<u8>, &Variable, Escape)) -> Vec<u8> {
        let mut line = Vec::with_capacity(256);
        for part in self.parts.iter() {
            match part {
                Part::Literal(text) => line.extend_from_slice(text.as_bytes()),
                Part::Variable(field) => variable(&mut line, field, self.escape),
            }
            if line.len() >= MAX_LINE {
                break;
            }
        }
        line.push(b'\n');
        line
    }

    pub(super) fn http(&self, record: HttpRecord<'_>) -> Vec<u8> {
        let mut id = None;
        let raw_target = record.session.req_header().raw_path();
        let redacted = record.log_fields.and_then(|fields| {
            std::str::from_utf8(raw_target)
                .ok()
                .and_then(|path| fields.redact_query(path))
        });
        let target = redacted.as_deref().map_or(raw_target, str::as_bytes);
        self.render(|line, field, escape| {
            let req = record.session.req_header();
            match field {
                Variable::RemoteAddr => display(line, record.client),
                Variable::RemoteUser => {
                    let user = req
                        .headers
                        .get(header::AUTHORIZATION)
                        .and_then(|value| basic_user(value.as_bytes()));
                    escaped(line, user.as_deref(), escape);
                }
                Variable::TimeLocal => time_local(line),
                Variable::Request => {
                    if redacted.is_none()
                        && matches!(
                            req.version,
                            Version::HTTP_09 | Version::HTTP_10 | Version::HTTP_11
                        )
                    {
                        let raw = record.session.to_h1_raw();
                        if let Some(end) = raw.iter().position(|&b| b == b'\r' || b == b'\n') {
                            escaped(line, Some(&raw[..end]), escape);
                            return;
                        }
                    }
                    line.extend_from_slice(req.method.as_str().as_bytes());
                    line.push(b' ');
                    escaped(line, Some(target), escape);
                    line.push(b' ');
                    line.extend_from_slice(protocol(req.version).as_bytes());
                }
                Variable::RequestMethod
                    if record.error_page && req.method != http::Method::HEAD =>
                {
                    line.extend_from_slice(b"GET")
                }
                Variable::RequestMethod => line.extend_from_slice(req.method.as_str().as_bytes()),
                Variable::RequestUri => escaped(line, Some(target), escape),
                Variable::Uri => escaped(
                    line,
                    Some(normalized_uri(req.uri.path().as_bytes()).as_ref()),
                    escape,
                ),
                Variable::Args => escaped(
                    line,
                    redacted
                        .as_deref()
                        .map_or_else(
                            || req.uri.query(),
                            |uri| uri.split_once('?').map(|(_, args)| args),
                        )
                        .map(str::as_bytes),
                    escape,
                ),
                Variable::ServerProtocol => {
                    line.extend_from_slice(protocol(req.version).as_bytes())
                }
                Variable::Status => {
                    let _ = write!(line, "{:03}", record.status.as_u16());
                }
                Variable::BodyBytesSent => display(line, Some(record.body_bytes)),
                Variable::RequestId => {
                    display(line, Some(id.get_or_insert_with(Uuid::new_v4).simple()))
                }
                Variable::KongRequestId => display(line, record.kong_id.map(|id| id.simple())),
                Variable::AdminRoute => {
                    escaped(line, record.admin_route.map(str::as_bytes), escape)
                }
                Variable::Time => duration(line, record.elapsed),
                Variable::UpstreamAddr => display(line, record.upstream),
                Variable::UpstreamStatus => display(line, record.upstream_status),
                Variable::UpstreamResponseTime => {
                    optional_duration(line, record.upstream_elapsed, escape)
                }
                Variable::UpstreamConnectTime => {
                    optional_duration(line, record.upstream_connect, escape)
                }
                Variable::UpstreamHeaderTime => {
                    optional_duration(line, record.upstream_header, escape)
                }
                Variable::Header(name) => {
                    for (index, value) in req.headers.get_all(name).iter().enumerate() {
                        if index > 0 {
                            line.extend_from_slice(b", ");
                        }
                        escaped(line, Some(value.as_bytes()), escape);
                    }
                    if !req.headers.contains_key(name) {
                        missing(line, escape);
                    }
                }
                _ => unreachable!("stream variable in HTTP format"),
            }
        })
    }

    pub(super) fn stream(&self, record: StreamRecord) -> Vec<u8> {
        self.render(|line, field, escape| match field {
            Variable::RemoteAddr => display(line, Some(record.client)),
            Variable::TimeLocal => time_local(line),
            Variable::Protocol => line.extend_from_slice(if record.udp { b"UDP" } else { b"TCP" }),
            Variable::Status => display(line, Some(record.status)),
            Variable::BytesSent => display(line, Some(record.sent)),
            Variable::BytesReceived => display(line, Some(record.received)),
            Variable::Time => duration(line, record.elapsed),
            Variable::UpstreamAddr => display(line, record.upstream),
            Variable::UpstreamResponseTime if record.upstream.is_some() => {
                duration(line, record.elapsed)
            }
            Variable::UpstreamResponseTime => missing(line, escape),
            _ => unreachable!("HTTP variable in stream format"),
        })
    }
}

impl Variable {
    fn parse(name: &str, stream: bool) -> Result<Self> {
        Ok(match name {
            "remote_addr" => Self::RemoteAddr,
            "time_local" => Self::TimeLocal,
            "status" => Self::Status,
            "upstream_addr" => Self::UpstreamAddr,
            "upstream_response_time" if !stream => Self::UpstreamResponseTime,
            "upstream_connect_time" if !stream => Self::UpstreamConnectTime,
            "upstream_header_time" if !stream => Self::UpstreamHeaderTime,
            "upstream_session_time" if stream => Self::UpstreamResponseTime,
            "remote_user" if !stream => Self::RemoteUser,
            "request" if !stream => Self::Request,
            "request_method" if !stream => Self::RequestMethod,
            "request_uri" if !stream => Self::RequestUri,
            "uri" if !stream => Self::Uri,
            "args" if !stream => Self::Args,
            "server_protocol" if !stream => Self::ServerProtocol,
            "body_bytes_sent" if !stream => Self::BodyBytesSent,
            "request_id" if !stream => Self::RequestId,
            "kong_request_id" if !stream => Self::KongRequestId,
            "kyorux_admin_route" if !stream => Self::AdminRoute,
            "request_time" if !stream => Self::Time,
            "upstream_status" if !stream => Self::UpstreamStatus,
            "protocol" if stream => Self::Protocol,
            "bytes_sent" if stream => Self::BytesSent,
            "bytes_received" if stream => Self::BytesReceived,
            "session_time" if stream => Self::Time,
            name if !stream && name.starts_with("http_") => Self::Header(HeaderName::from_bytes(
                name[5..].replace('_', "-").as_bytes(),
            )?),
            _ => bail!("unsupported log format variable '${name}'"),
        })
    }
}

fn protocol(version: Version) -> &'static str {
    match version {
        Version::HTTP_09 => "HTTP/0.9",
        Version::HTTP_10 => "HTTP/1.0",
        Version::HTTP_2 => "HTTP/2.0",
        _ => "HTTP/1.1",
    }
}

fn basic_user(authorization: &[u8]) -> Option<Vec<u8>> {
    let (scheme, value) = authorization.split_at_checked(6)?;
    if !scheme.eq_ignore_ascii_case(b"Basic ") {
        return None;
    }
    let encoded = value.trim_ascii_start();
    let mut decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .ok()?;
    let end = decoded.iter().position(|&byte| byte == b':')?;
    if end == 0 {
        return None;
    }
    decoded.truncate(end);
    Some(decoded)
}

fn normalized_uri(path: &[u8]) -> Cow<'_, [u8]> {
    let decoded = Cow::from(percent_encoding::percent_decode(path));
    if !decoded.starts_with(b"/") || !decoded.windows(2).any(|p| p == b"//" || p == b"/.") {
        return decoded;
    }
    let mut result = Vec::with_capacity(decoded.len());
    for component in decoded.split(|&byte| byte == b'/') {
        match component {
            b"" | b"." => {}
            b".." => result.truncate(result.iter().rposition(|&b| b == b'/').unwrap_or(0)),
            _ => {
                result.push(b'/');
                result.extend_from_slice(component);
            }
        }
    }
    if result.is_empty()
        || decoded.ends_with(b"/")
        || decoded.ends_with(b"/.")
        || decoded.ends_with(b"/..")
    {
        result.push(b'/');
    }
    Cow::Owned(result)
}

fn display(line: &mut Vec<u8>, value: Option<impl std::fmt::Display>) {
    if let Some(value) = value {
        let _ = write!(line, "{value}");
    } else {
        line.push(b'-');
    }
}

fn duration(line: &mut Vec<u8>, elapsed: Duration) {
    let _ = write!(line, "{}.{:03}", elapsed.as_secs(), elapsed.subsec_millis());
}

fn optional_duration(line: &mut Vec<u8>, elapsed: Option<Duration>, escape: Escape) {
    match elapsed {
        Some(elapsed) => duration(line, elapsed),
        None => missing(line, escape),
    }
}

fn time_local(line: &mut Vec<u8>) {
    thread_local! { static TIME: RefCell<(i64, Vec<u8>)> = const { RefCell::new((i64::MIN, Vec::new())) }; }
    let now = OffsetDateTime::now_utc();
    TIME.with_borrow_mut(|(second, formatted)| {
        if *second != now.unix_timestamp() {
            *second = now.unix_timestamp();
            formatted.clear();
            let offset = time::UtcOffset::local_offset_at(now).unwrap_or(time::UtcOffset::UTC);
            let now = now.to_offset(offset);
            let minutes = offset.whole_minutes().unsigned_abs();
            let sign = if offset.is_negative() { '-' } else { '+' };
            let month = &[
                "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
            ][now.month() as usize - 1];
            let _ = write!(
                formatted,
                "{:02}/{month}/{}:{:02}:{:02}:{:02} {sign}{:02}{:02}",
                now.day(),
                now.year(),
                now.hour(),
                now.minute(),
                now.second(),
                minutes / 60,
                minutes % 60
            );
        }
        line.extend_from_slice(formatted);
    });
}

fn missing(line: &mut Vec<u8>, escape: Escape) {
    if !matches!(escape, Escape::Json) {
        line.push(b'-');
    }
}

fn escaped(line: &mut Vec<u8>, value: Option<&[u8]>, escape: Escape) {
    let Some(value) = value else {
        return missing(line, escape);
    };
    for &byte in value {
        match escape {
            Escape::Default if !(32..127).contains(&byte) || matches!(byte, b'"' | b'\\') => {
                let _ = write!(line, "\\x{byte:02X}");
            }
            Escape::Json if byte == b'"' => line.extend_from_slice(b"\\\""),
            Escape::Json if byte == b'\\' => line.extend_from_slice(b"\\\\"),
            Escape::Json if byte == b'\n' => line.extend_from_slice(b"\\n"),
            Escape::Json if byte == b'\r' => line.extend_from_slice(b"\\r"),
            Escape::Json if byte == b'\t' => line.extend_from_slice(b"\\t"),
            Escape::Json if byte == 8 => line.extend_from_slice(b"\\b"),
            Escape::Json if byte == 12 => line.extend_from_slice(b"\\f"),
            Escape::Json if byte < 32 => {
                let _ = write!(line, "\\u00{byte:02X}");
            }
            _ => line.push(byte),
        }
        if line.len() >= MAX_LINE {
            break;
        }
    }
}

/// Tokenize the Nginx directive arguments supplied in a Kong property.
pub fn directive_words(input: &str) -> Result<Vec<String>> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quote = None;
    let mut started = false;
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' if chars
                .peek()
                .is_some_and(|&c| matches!(c, '\\' | '\'' | '"' | 't' | 'r' | 'n')) =>
            {
                let escaped = chars.next().unwrap();
                word.push(match escaped {
                    't' => '\t',
                    'r' => '\r',
                    'n' => '\n',
                    c => c,
                });
            }
            '\'' | '"' if quote == Some(ch) => quote = None,
            '\'' | '"' if quote.is_none() => quote = Some(ch),
            ch if ch.is_ascii_whitespace() && quote.is_none() => {
                if started {
                    words.push(std::mem::take(&mut word));
                }
                started = false;
                continue;
            }
            ';' if quote.is_none() => bail!("unexpected Nginx directive separator"),
            _ => word.push(ch),
        }
        started = true;
    }
    ensure!(quote.is_none(), "unterminated Nginx directive quote");
    if started {
        words.push(word);
    }
    Ok(words)
}
