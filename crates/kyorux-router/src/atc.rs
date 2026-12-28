use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::LazyLock;

use atc_router::ast::{Type, Value};
use atc_router::context::Context;
use atc_router::router::Router as AtcRouter;
use atc_router::schema::Schema;
use atc_router::semantics::{FieldCounter, Validate};

use crate::{
    HEADER_PREFIX, HOST, METHOD, Match, PATH, PORT, RequestFields, RequestInfo, RouteSpec,
    RouterFlavor, SPLIT_NAMESPACE, Uuid, header_values, transform,
};

const QUERY_PREFIX: &str = "http.queries.";
const SEGMENT_PREFIX: &str = "http.path.segments.";
const SEGMENT_COUNT: &str = "http.path.segments.len";
const PROTOCOL: &str = "net.protocol";
const SNI: &str = "tls.sni";
const SOURCE_IP: &str = "net.src.ip";
const SOURCE_PORT: &str = "net.src.port";
const DESTINATION_IP: &str = "net.dst.ip";

static SCHEMA: LazyLock<Schema> = LazyLock::new(|| {
    let mut schema = Schema::default();
    for field in [
        PATH,
        METHOD,
        HOST,
        PROTOCOL,
        SNI,
        "http.headers.*",
        "http.queries.*",
        "http.path.segments.*",
    ] {
        schema.add_field(field, Type::String);
    }
    for field in [PORT, SOURCE_PORT, SEGMENT_COUNT] {
        schema.add_field(field, Type::Int);
    }
    for field in [SOURCE_IP, DESTINATION_IP] {
        schema.add_field(field, Type::IpAddr);
    }
    schema
});

// This deprecated field is still accepted by Kong's expression route schema.
static LEGACY_PORT: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r"net\.port(\s*)([=><!])").unwrap());

/// Keep parser failures inside route validation.
pub(crate) fn parse(expression: &str) -> Result<atc_router::ast::Expression, String> {
    std::panic::catch_unwind(|| atc_router::parser::parse(expression))
        .map_err(|_| "invalid expression: unsupported operator spelling".to_owned())?
        .map_err(|error| error.to_string())
}

/// Validate explicit expression syntax and HTTP fields independently of a service.
pub fn validate_expression(expression: &str) -> Result<(), String> {
    let expression = amend(expression);
    let ast = parse(&expression)?;
    let mut fields = HashMap::new();
    ast.add_to_counter(&mut fields);
    if let Some(field) = fields.keys().find(|field| SCHEMA.type_of(field).is_none()) {
        return Err(format!("unknown expression field {field:?}"));
    }
    validate_segments(fields.keys())?;
    ast.validate(&SCHEMA)
}

pub(super) fn amend(expression: &str) -> std::borrow::Cow<'_, str> {
    // The pinned parser accepts arbitrary grammar whitespace in "not in"
    // but expects exactly one space when building its AST. Skip both kinds
    // of string literal and entire field names during normalization.
    static TOKENS: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(
            r##"(?s)r#".*?"#|"(?:[^"\\]|\\.)*"|(?P<op>not[ \t\r\n]*in)|[a-zA-Z][a-zA-Z0-9_.]*"##,
        )
        .unwrap()
    });
    let amended = LEGACY_PORT.replace_all(expression, "net.dst.port${1}${2}");
    if !amended.contains("not") {
        return amended;
    }
    TOKENS
        .replace_all(&amended, |c: &regex::Captures<'_>| {
            if c.name("op").is_some() {
                "not in".to_owned()
            } else {
                c[0].to_owned()
            }
        })
        .into_owned()
        .into()
}

fn validate_segments<'a>(fields: impl Iterator<Item = &'a String>) -> Result<(), String> {
    for field in fields {
        if let Some(suffix) = field.strip_prefix(SEGMENT_PREFIX)
            && suffix != "len"
            && segment_range(suffix).is_none()
        {
            return Err(format!(
                "invalid expression field {field:?}: expected an index or ascending range"
            ));
        }
    }
    Ok(())
}

pub(super) struct Router {
    atc: AtcRouter<'static>,
    matchers: HashMap<Uuid, usize>,
    flavor: RouterFlavor,
}

impl Router {
    pub(super) fn new(flavor: RouterFlavor) -> Self {
        Self {
            atc: AtcRouter::new(&SCHEMA),
            matchers: HashMap::new(),
            flavor,
        }
    }

    pub(super) fn add_route(&mut self, route: &RouteSpec, entry: usize) -> Result<(), String> {
        let groups = transform::path_groups(&route.paths);
        for (index, paths) in groups.iter().enumerate() {
            let id = if groups.len() == 1 {
                route.id
            } else {
                Uuid::new_v5(
                    &SPLIT_NAMESPACE,
                    format!("{}#{}", route.id, index + 1).as_bytes(),
                )
            };
            if self.matchers.insert(id, entry).is_some() {
                return Err("duplicate matcher id".into());
            }

            let (mut expression, priority) = match &route.expression {
                Some(expression) => (
                    amend(expression).into_owned(),
                    (0xff << 56) | route.priority as u64,
                ),
                None => transform::matcher(route, paths),
            };

            // HTTPS-only routes participate in HTTP matching so the proxy can redirect.
            if self.flavor == RouterFlavor::Expressions {
                match route.protocols.as_slice() {
                    [protocol] if matches!(protocol.as_str(), "http" | "grpc") => {
                        expression.push_str(r#" && (net.protocol == "http")"#);
                    }
                    [protocol] if protocol == "grpcs" => {
                        expression.push_str(r#" && (net.protocol == "https")"#);
                    }
                    _ => {}
                }
            }

            let priority =
                usize::try_from(priority).map_err(|_| "ATC priority requires a 64-bit target")?;
            // add_matcher parses internally and can hit the same parser panic.
            if route.expression.is_some() {
                parse(&expression).map_err(|error| format!("invalid expression: {error}"))?;
            }
            self.atc
                .add_matcher(priority, id, &expression)
                .map_err(|error| {
                    if route.expression.is_some() {
                        format!("invalid expression: {error}")
                    } else {
                        format!("invalid matcher for paths {paths:?}: {error}")
                    }
                })?;
        }
        Ok(())
    }

    pub(super) fn finish(&self) -> Result<RequestFields, String> {
        let fields = &self.atc.fields;
        validate_segments(fields.keys())?;
        Ok(RequestFields {
            headers: fields.keys().any(|field| field.starts_with(HEADER_PREFIX)),
            query: fields.keys().any(|field| field.starts_with(QUERY_PREFIX)),
            source: fields.contains_key(SOURCE_IP) || fields.contains_key(SOURCE_PORT),
            destination_ip: fields.contains_key(DESTINATION_IP),
            sni: fields.contains_key(SNI),
        })
    }

    pub(super) fn select(&self, request: &RequestInfo<'_>, path: &str) -> Option<Match> {
        let mut context = Context::new(&SCHEMA);
        let (host, host_port) = transform::split_host_port(request.host.unwrap_or_default());
        let mut segments = None;
        for field in self.atc.fields.keys() {
            let value = match field.as_str() {
                PATH => Some(string(path)),
                METHOD => Some(string(request.method)),
                HOST => request.host.map(|_| string(host)),
                PORT => host_port
                    .or(request.destination_port)
                    .map(|p| Value::Int(p.into())),
                PROTOCOL => Some(string(request.scheme)),
                SNI => request.sni.map(string),
                SOURCE_IP => request.source.map(|addr| Value::IpAddr(addr.ip())),
                SOURCE_PORT => request
                    .source
                    .as_ref()
                    .map(SocketAddr::port)
                    .map(|p| Value::Int(p.into())),
                DESTINATION_IP => request.destination_ip.map(Value::IpAddr),
                _ => {
                    let Some(suffix) = field.strip_prefix(SEGMENT_PREFIX) else {
                        continue;
                    };
                    let segments = segments.get_or_insert_with(|| {
                        path.get(1..)
                            .unwrap_or_default()
                            .split_terminator('/')
                            .collect::<Vec<_>>()
                    });
                    if field == SEGMENT_COUNT {
                        Some(Value::Int(segments.len() as i64))
                    } else {
                        segment_range(suffix)
                            .and_then(|range| segments.get(range))
                            .map(|parts| Value::String(parts.join("/")))
                    }
                }
            };
            if let Some(value) = value {
                context.add_value(field, value);
            }
        }

        if self.flavor == RouterFlavor::TraditionalCompatible {
            for (name, value) in request.headers {
                let field = transform::header_field(name);
                if self.atc.fields.contains_key(&field) {
                    context.add_value(&field, string(value));
                }
            }
        } else {
            for field in self.atc.fields.keys() {
                if let Some(name) = field.strip_prefix(HEADER_PREFIX) {
                    // any() captures the first matching value in wire order.
                    for value in header_values(request.headers, name) {
                        context.add_value(field, string(value));
                    }
                }
            }
            if self
                .atc
                .fields
                .keys()
                .any(|field| field.starts_with(QUERY_PREFIX))
                && let Some(query) = request
                    .raw_query
                    .or_else(|| request.path.split_once('?').map(|(_, query)| query))
            {
                // Routing sees every argument, without a table limit.
                let values = form_urlencoded::parse(query.as_bytes())
                    .filter(|(name, _)| !name.is_empty())
                    .filter_map(|(name, value)| {
                        let field = format!("{QUERY_PREFIX}{name}");
                        self.atc
                            .fields
                            .contains_key(&field)
                            .then_some((field, value))
                    });
                for (field, value) in values {
                    context.add_value(&field, Value::String(value.into_owned()));
                }
            }
        }

        self.atc.execute(&mut context);
        let mut result = context.result?;
        Some(Match {
            entry: self.matchers[&result.uuid],
            path: match result.matches.remove(PATH) {
                Some(Value::String(path)) if !path.is_empty() => Some(path),
                _ => None,
            },
            postfix: None,
            captures: (result.captures.len() > 1).then(|| result.captures.into_iter().collect()),
        })
    }
}

fn string(value: &str) -> Value {
    Value::String(value.into())
}

fn segment_range(suffix: &str) -> Option<std::ops::RangeInclusive<usize>> {
    fn index(value: &str) -> Option<usize> {
        if value == "0"
            || (!value.is_empty()
                && !value.starts_with('0')
                && value.bytes().all(|b| b.is_ascii_digit()))
        {
            // An arbitrarily large, well-formed index can never match a request.
            return Some(value.parse().unwrap_or(usize::MAX));
        }
        None
    }
    if let Some((start, end)) = suffix.split_once('_') {
        // Compare decimal strings before saturating the indices at usize::MAX.
        if (start.len(), start) >= (end.len(), end) {
            return None;
        }
        Some(index(start)?..=index(end)?)
    } else {
        let pos = index(suffix)?;
        Some(pos..=pos)
    }
}

#[cfg(test)]
mod parser_tests {
    #[test]
    fn normalizes_operator_spacing_outside_literals() {
        for op in ["notin", "not  in", "not\tin", "not\nin"] {
            let expression = format!("net.src.ip {op} 192.0.2.0/24");
            super::validate_expression(&expression).unwrap();
        }
        let literal = r##"http.queries.notin == "not  in" && http.path ~ r#"not"in notin"#"##;
        assert_eq!(super::amend(literal), literal);
        assert!(super::validate_expression("net.src.ip not in").is_err());
    }
}
