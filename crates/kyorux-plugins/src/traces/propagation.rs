//! Kong's ordered extraction, header removal and independent per-format injection.
use http::{HeaderMap, HeaderName, HeaderValue};
use kyorux_pdk::{
    UpstreamRequest,
    schema::{ConfigReader, validate_header_name},
};
use percent_encoding::{NON_ALPHANUMERIC, percent_decode_str, percent_encode};
use serde_json::{Map, Value};

const LEGACY: &[&str] = &["b3", "w3c", "jaeger", "ot", "datadog", "aws", "gcp"];

pub(super) struct Propagation {
    extract: Vec<String>,
    clear: Vec<String>,
    inject: Vec<String>,
    default_format: String,
}

fn format_name(name: &str) -> Result<(), String> {
    if LEGACY.contains(&name) || name == "b3-single" {
        Ok(())
    } else {
        Err(format!("invalid propagation format: {name}"))
    }
}

impl Propagation {
    pub fn parse(reader: &mut ConfigReader<'_>, zipkin: bool) -> Self {
        let header_is_null = reader.value("header_type").is_some_and(Value::is_null);
        let header = reader.string("header_type", "preserve");
        if zipkin && header_is_null {
            reader.error("header_type", kyorux_pdk::schema::ERR_REQUIRED);
        }
        let plugin = if zipkin {
            super::ZIPKIN
        } else {
            super::OPENTELEMETRY
        };
        match header.as_str() {
            "preserve" => {}
            "ignore" => tracing::warn!(
                plugin,
                "config.header_type is deprecated, please use config.propagation options instead"
            ),
            name => match format_name(name) {
                Ok(()) => tracing::warn!(
                    plugin,
                    "config.header_type is deprecated, please use config.propagation options instead"
                ),
                Err(error) => reader.error("header_type", error),
            },
        }
        let default = if zipkin { "b3" } else { "w3c" };
        let legacy_default = if zipkin {
            if reader
                .value("default_header_type")
                .is_some_and(Value::is_null)
            {
                reader.error("default_header_type", kyorux_pdk::schema::ERR_REQUIRED);
            }
            Some(reader.string("default_header_type", default))
        } else {
            None
        };
        if let Some(name) = &legacy_default
            && name != default
        {
            match format_name(name) {
                Ok(()) => tracing::warn!(
                    plugin,
                    "config.default_header_type is deprecated, please use config.propagation.default_format instead"
                ),
                Err(error) => reader.error("default_header_type", error),
            }
        }
        let value = match reader.value("propagation") {
            Some(Value::Null) => {
                reader.error("propagation", kyorux_pdk::schema::ERR_REQUIRED);
                &Value::Null
            }
            Some(value) => value,
            None => &Value::Null,
        };
        let mut r = ConfigReader::new(value);
        let configured_default = r.opt_string("default_format");
        if value.is_object() && configured_default.is_none() {
            r.error("default_format", kyorux_pdk::schema::ERR_REQUIRED);
        }
        let mut default_format = configured_default.unwrap_or_else(|| default.to_owned());
        if let Err(e) = format_name(&default_format) {
            r.error("default_format", e);
        }
        let clear = r.string_array("clear", Some(&[]), validate_header_name);
        let mut extract = r.string_array("extract", Some(&[]), |name| {
            if name == "b3-single" {
                Err("use b3 to extract b3-single".into())
            } else {
                format_name(name)
            }
        });
        let mut inject = r.string_array("inject", Some(&[]), |name| {
            if name == "preserve" {
                Ok(())
            } else {
                format_name(name)
            }
        });
        super::nested(reader, "propagation", r.finish());
        // Empty arrays explicitly disable a strategy. Only missing/null fields
        // select the legacy header_type conversion.
        if !header_is_null
            && ["extract", "clear", "inject"]
                .iter()
                .all(|k| value[*k].is_null())
        {
            if let Some(legacy) = legacy_default {
                default_format = legacy;
            }
            if header == "ignore" {
                inject.push(default_format.clone());
            } else {
                extract = LEGACY.iter().map(|s| s.to_string()).collect();
                inject.push("preserve".into());
                if header != "preserve" {
                    inject.push(header);
                }
            }
        }
        Self {
            extract,
            clear,
            inject,
            default_format,
        }
    }

    pub fn extract(&self, headers: &HeaderMap) -> Incoming {
        for name in &self.extract {
            if let Some(mut ctx) = extract(name, headers) {
                ctx.format = name.clone();
                return ctx;
            }
        }
        Incoming::default()
    }

    pub fn inject(
        &self,
        up: &mut UpstreamRequest,
        ids: &mut Map<String, Value>,
        incoming: &Incoming,
        out: Outgoing,
    ) {
        for name in &self.clear {
            up.clear_header(name);
        }
        for format in &self.inject {
            let name = match format.as_str() {
                "preserve" if incoming.format.is_empty() => &self.default_format,
                "preserve" if incoming.single => "b3-single",
                "preserve" => &incoming.format,
                other => other,
            };
            let id = incoming.write(name, up, &out);
            let key = if name == "b3-single" { "b3" } else { name };
            ids.insert(key.into(), id.into());
        }
    }
}

#[derive(Default, Debug)]
pub(super) struct Incoming {
    format: String,
    pub trace: Option<u128>,
    pub span: Option<u64>,
    pub parent: Option<u64>,
    pub sampled: Option<bool>,
    pub flags: Option<String>,
    pub w3c_flags: u8,
    pub reuse: bool,
    single: bool,
    width: usize,
    baggage: Vec<(String, Vec<u8>)>,
}

pub(super) struct Outgoing {
    pub trace: u128,
    pub span: u64,
    pub parent: Option<u64>,
    pub sampled: Option<bool>,
}

fn one<'a>(h: &'a HeaderMap, key: &str) -> Option<&'a str> {
    let mut values = h.get_all(key).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

fn hex(s: &str, lengths: &[usize]) -> Option<u128> {
    if !lengths.contains(&s.len()) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u128::from_str_radix(s, 16).ok()
}

fn boolean(value: &str) -> Option<bool> {
    match value {
        "true" | "1" => Some(true),
        "false" | "0" => Some(false),
        _ => None,
    }
}

fn decimal(s: &str) -> Option<u128> {
    let s = s.trim();
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    // The OpenSSL big number extractor keeps the least significant ID bytes.
    Some(s.bytes().fold(0_u128, |n, b| {
        n.wrapping_mul(10).wrapping_add((b - b'0') as u128)
    }))
}

fn fields<const N: usize>(s: &str, sep: char) -> Option<[&str; N]> {
    let mut iter = s.split(sep);
    let result = std::array::from_fn(|_| iter.next().unwrap_or(""));
    (iter.next().is_none() && !result.contains(&"")).then_some(result)
}

fn extract(format: &str, h: &HeaderMap) -> Option<Incoming> {
    let mut c = Incoming::default();
    let get = |key| one(h, key);
    match format {
        "w3c" => {
            let ["00", trace, span, flags] = fields(get("traceparent")?, '-')? else {
                return None;
            };
            c.trace = Some(hex(trace, &[32]).filter(|t| *t != 0)?);
            c.width = 16;
            c.span = Some(hex(span, &[16]).filter(|s| *s != 0)? as u64);
            c.w3c_flags = hex(flags, &[2])? as u8;
            c.sampled = Some(c.w3c_flags & 1 == 1);
        }
        "b3" => return b3(h),
        "jaeger" => {
            let [trace, span, parent, flags] = fields(get("uber-trace-id")?, ':')?;
            if trace.len() > 32 || span.len() > 16 || !parent.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return None;
            }
            c.trace = Some(hex(trace, &[trace.len()]).filter(|t| *t != 0)?);
            c.width = trace.len().div_ceil(2);
            c.span = Some(hex(span, &[span.len()]).filter(|s| *s != 0)? as u64);
            let parent = &parent[parent.len().saturating_sub(16)..];
            c.parent = Some(hex(parent, &[parent.len()])? as u64);
            c.reuse = true;
            c.sampled = Some(hex(flags, &[1, 2])? & 1 == 1);
            c.baggage = baggage(h, "uberctx-");
        }
        "ot" => {
            if !["ot-tracer-traceid", "ot-tracer-spanid", "ot-tracer-sampled"]
                .iter()
                .any(|k| h.contains_key(*k))
            {
                return None;
            }
            c.sampled = get("ot-tracer-sampled").and_then(boolean);
            if let Some(t) = get("ot-tracer-traceid")
                && let Some(id) = hex(t, &[16, 32])
                && let Some(span) = optional_span(h, "ot-tracer-spanid")
            {
                c.width = t.len() / 2;
                c.trace = Some(id);
                c.span = span;
            }
            c.baggage = baggage(h, "ot-baggage-");
        }
        "aws" => {
            for pair in get("x-amzn-trace-id")?.split(';') {
                let Some((key, value)) = pair.split_once('=') else {
                    continue;
                };
                let value = value.trim();
                match key.trim() {
                    "Root" => {
                        let ["1", time, id] = fields(value, '-')? else {
                            return None;
                        };
                        c.trace = Some(hex(time, &[8])? << 96 | hex(id, &[24])?);
                        c.width = 16;
                    }
                    "Parent" => c.span = Some(hex(value, &[16])? as u64),
                    "Sampled" if matches!(value, "0" | "1") => c.sampled = boolean(value),
                    "Sampled" => return None,
                    _ => {}
                }
            }
        }
        "gcp" => {
            let (trace, rest) = get("x-cloud-trace-context")?.split_once('/')?;
            if trace.bytes().any(|b| b.is_ascii_uppercase()) {
                return None;
            }
            let (span, flag) = rest.split_once(";o=").unwrap_or((rest, "0"));
            if flag.len() != 1
                || !flag.as_bytes()[0].is_ascii_digit()
                || span.len() > 20
                || span.trim() != span
            {
                return None;
            }
            c.trace = Some(hex(trace, &[32])?);
            c.width = 16;
            c.span = Some(decimal(span)? as u64);
            c.sampled = Some(flag == "1");
        }
        "datadog" => {
            c.sampled = match get("x-datadog-sampling-priority") {
                Some("1" | "2") => Some(true),
                Some("0" | "-1") => Some(false),
                Some(_) => return None,
                None if h.contains_key("x-datadog-sampling-priority") => return None,
                None => None,
            };
            if let Some(text) = get("x-datadog-trace-id")
                && let Some(id) = decimal(text)
            {
                c.trace = Some(id);
                c.width = if text.trim().parse::<u128>().is_ok() {
                    (128 - id.leading_zeros() as usize).div_ceil(8)
                } else {
                    17
                };
                c.span = get("x-datadog-parent-id")
                    .and_then(decimal)
                    .map(|id| id as u64);
            }
        }
        _ => return None,
    }
    (c.trace.is_some() || c.sampled.is_some() || c.span.is_some() || !c.baggage.is_empty())
        .then_some(c)
}

fn baggage(h: &HeaderMap, prefix: &str) -> Vec<(String, Vec<u8>)> {
    h.iter()
        .filter_map(|(name, v)| {
            let key = name.as_str().strip_prefix(prefix)?;
            Some((
                key.into(),
                percent_decode_str(&v.to_str().ok()?.replace('+', " ")).collect(),
            ))
        })
        .collect()
}

// The outer None invalidates the entire set of multi-header IDs.
fn optional_span(h: &HeaderMap, name: &str) -> Option<Option<u64>> {
    if !h.contains_key(name) {
        return Some(None);
    }
    Some(Some(hex(one(h, name)?, &[16])? as u64))
}

fn b3_suffix(tail: &str) -> Option<(&str, Option<u64>)> {
    let tail = tail.strip_prefix('-').unwrap_or(tail);
    let read_parent = |part: &str| {
        let part = part.strip_prefix('-').unwrap_or(part);
        if part.is_empty() {
            Some(None)
        } else {
            hex(part, &[16]).map(|id| Some(id as u64))
        }
    };
    if tail.starts_with(['0', '1', 'd']) {
        let (sampled, rest) = tail.split_at(1);
        if let Some(parent) = read_parent(rest) {
            return Some((sampled, parent));
        }
    }
    read_parent(tail).map(|parent| ("", parent))
}

fn b3(h: &HeaderMap) -> Option<Incoming> {
    if ![
        "b3",
        "tracestate",
        "x-b3-traceid",
        "x-b3-spanid",
        "x-b3-parentspanid",
        "x-b3-sampled",
        "x-b3-flags",
    ]
    .iter()
    .any(|k| h.contains_key(*k))
    {
        return None;
    }
    let mut c = Incoming {
        reuse: true,
        ..Default::default()
    };
    let single = if h.contains_key("b3") {
        one(h, "b3")
    } else {
        h.get_all("tracestate").iter().find_map(|v| {
            v.to_str()
                .ok()?
                .strip_prefix("b3=")
                .filter(|s| !s.is_empty())
        })
    };
    if let Some(value) = single {
        c.single = true;
        let mut flag = value;
        if let Some((trace, rest)) = value.split_once('-')
            && let Some(t) = hex(trace, &[16, 32])
            && let Some((span, tail)) = rest.split_at_checked(16)
            && let Some(s) = hex(span, &[16])
            && let Some((sampled, parent)) = b3_suffix(tail)
        {
            c.width = trace.len() / 2;
            c.trace = Some(t);
            c.span = Some(s as u64);
            c.parent = parent;
            flag = sampled;
        }
        match flag {
            "d" => {
                c.flags = Some("1".into());
                c.sampled = Some(true);
            }
            "0" | "1" => c.sampled = boolean(flag),
            _ => {}
        }
    }
    let debug = one(h, "x-b3-flags");
    c.flags = c.flags.or_else(|| debug.map(str::to_string));
    c.sampled = c.sampled.or_else(|| {
        if debug == Some("1") {
            Some(true)
        } else {
            one(h, "x-b3-sampled").and_then(boolean)
        }
    });
    let trace = one(h, "x-b3-traceid");
    let id = trace.and_then(|t| hex(t, &[16, 32]));
    if (id.is_some() || !h.contains_key("x-b3-traceid"))
        && let Some(span) = optional_span(h, "x-b3-spanid")
        && let Some(parent) = optional_span(h, "x-b3-parentspanid")
    {
        if c.trace.is_none() {
            c.trace = id;
            c.width = trace.map_or(0, |t| t.len() / 2);
        }
        if c.trace.is_some() {
            c.span = c.span.or(span);
            c.parent = c.parent.or(parent);
        }
    }
    Some(c)
}

impl Incoming {
    fn write(&self, name: &str, up: &mut UpstreamRequest, out: &Outgoing) -> String {
        let short = match name {
            "ot" => self.width != 16,
            "b3" | "b3-single" | "jaeger" => self.width == 8,
            _ => false,
        };
        let trace = match name {
            "datadog" => (out.trace as u64).to_string(),
            _ if short => format!("{:016x}", out.trace as u64),
            _ => format!("{:032x}", out.trace),
        };
        let span = format!("{:016x}", out.span);
        let parent = out.parent.map(|id| format!("{id:016x}"));
        let sampled = if out.sampled == Some(true) { "1" } else { "0" };
        let mut set = |key: &str, value: &str| {
            if let (Ok(key), Ok(value)) = (
                HeaderName::from_bytes(key.as_bytes()),
                HeaderValue::from_str(value),
            ) {
                up.set_header(key, value);
            }
        };
        match name {
            "w3c" => set("traceparent", &format!("00-{trace}-{span}-0{sampled}")),
            "b3" => {
                set("x-b3-traceid", &trace);
                set("x-b3-spanid", &span);
                if let Some(p) = parent {
                    set("x-b3-parentspanid", &p)
                }
                if let Some(flags) = &self.flags {
                    set("x-b3-flags", flags)
                } else {
                    set("x-b3-sampled", sampled)
                }
            }
            "b3-single" => {
                let mut value = format!("{trace}-{span}");
                if self.flags.as_deref() == Some("1") {
                    value.push_str("-d")
                } else if out.sampled.is_some() {
                    value.push('-');
                    value.push_str(sampled)
                }
                if let Some(p) = parent {
                    value.push('-');
                    value.push_str(&p)
                }
                set("b3", &value);
            }
            "ot" | "jaeger" => {
                let prefix = if name == "ot" {
                    set("ot-tracer-traceid", &trace);
                    set("ot-tracer-spanid", &span);
                    if out.sampled.is_some() {
                        set("ot-tracer-sampled", sampled)
                    }
                    "ot-baggage-"
                } else {
                    set(
                        "uber-trace-id",
                        &format!(
                            "{trace}:{span}:{}:0{sampled}",
                            parent.as_deref().unwrap_or("0")
                        ),
                    );
                    "uberctx-"
                };
                const ESCAPE: &percent_encoding::AsciiSet = &NON_ALPHANUMERIC
                    .remove(b'-')
                    .remove(b'.')
                    .remove(b'_')
                    .remove(b'~');
                for (key, value) in &self.baggage {
                    set(
                        &format!("{prefix}{key}"),
                        &percent_encode(value, ESCAPE).to_string(),
                    );
                }
            }
            "aws" => set(
                "x-amzn-trace-id",
                &format!(
                    "Root=1-{}-{};Parent={span};Sampled={sampled}",
                    &trace[..8],
                    &trace[8..]
                ),
            ),
            "gcp" => set(
                "x-cloud-trace-context",
                &format!("{trace}/{};o={sampled}", out.span),
            ),
            "datadog" => {
                set("x-datadog-trace-id", &trace);
                set("x-datadog-parent-id", &out.span.to_string());
                if out.sampled.is_some() {
                    set("x-datadog-sampling-priority", sampled)
                }
            }
            _ => unreachable!("validated injector"),
        }
        trace
    }
}

#[cfg(test)]
mod tests {
    use http::Method;
    use kyorux_pdk::RequestInfo;
    use serde_json::json;

    use super::*;

    const TRACE: u128 = 0x0af7651916cd43dd8448eb211c80319c;
    const SPAN: u64 = 0xb7ad6b7169203331;

    fn headers(values: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in values {
            map.append(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                value.parse().unwrap(),
            );
        }
        map
    }

    fn config(config: Value, zipkin: bool) -> Propagation {
        let mut r = ConfigReader::new(&config);
        let p = Propagation::parse(&mut r, zipkin);
        r.finish().unwrap();
        p
    }

    #[test]
    fn extracts_the_reference_vectors() {
        let vectors = [
            (
                "w3c",
                "traceparent",
                "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-ef",
                TRACE,
                16,
                true,
            ),
            (
                "b3",
                "b3",
                "8448eb211c80319c-b7ad6b7169203331-d",
                TRACE as u64 as u128,
                8,
                true,
            ),
            (
                "jaeger",
                "uber-trace-id",
                "0af7651916cd43dd8448eb211c80319c:b7ad6b7169203331:0:1",
                TRACE,
                16,
                true,
            ),
            (
                "gcp",
                "x-cloud-trace-context",
                "0af7651916cd43dd8448eb211c80319c/13235353014750950193;o=0",
                TRACE,
                16,
                false,
            ),
            (
                "aws",
                "x-amzn-trace-id",
                "Root=1-0af76519-16cd43dd8448eb211c80319c; Parent=b7ad6b7169203331; Sampled=0",
                TRACE,
                16,
                false,
            ),
        ];
        for (format, key, value, trace, width, sampled) in vectors {
            let ctx = extract(format, &headers(&[(key, value)])).unwrap();
            assert_eq!(ctx.trace, Some(trace), "{format}");
            assert_eq!(ctx.width, width, "{format}");
            assert_eq!(ctx.span, Some(SPAN), "{format}");
            assert_eq!(ctx.sampled, Some(sampled), "{format}");
        }
        let ot = headers(&[
            ("ot-tracer-traceid", "8448eb211c80319c"),
            ("ot-tracer-spanid", "b7ad6b7169203331"),
            ("ot-tracer-sampled", "true"),
            ("ot-baggage-foo", "a%2Bb+c"),
        ]);
        let ctx = extract("ot", &ot).unwrap();
        assert_eq!(ctx.trace, Some(TRACE as u64 as u128));
        assert_eq!(ctx.span, Some(SPAN));
        assert_eq!(ctx.sampled, Some(true));
        assert_eq!(ctx.baggage, [("foo".into(), b"a+b c".to_vec())]);

        let datadog = headers(&[
            ("x-datadog-trace-id", " 9532127138774266268 "),
            ("x-datadog-parent-id", "13235353014750950193"),
            ("x-datadog-sampling-priority", "-1"),
        ]);
        let ctx = extract("datadog", &datadog).unwrap();
        assert_eq!(ctx.trace, Some(TRACE as u64 as u128));
        assert_eq!(ctx.span, Some(SPAN));
        assert_eq!(ctx.sampled, Some(false));
    }

    #[test]
    fn b3_single_keeps_sampling_and_parent_independent() {
        let map = headers(&[
            ("tracestate", "unrelated=value"),
            (
                "tracestate",
                "b3=8448eb211c80319c-b7ad6b7169203331-1234567890123456",
            ),
            ("x-b3-sampled", "false"),
        ]);
        let c = b3(&map).unwrap();
        assert!(c.single && c.reuse);
        assert_eq!(c.sampled, Some(false));
        assert_eq!(c.parent, Some(0x1234567890123456));
        let map = headers(&[
            ("b3", "0"),
            ("x-b3-flags", "1"),
            ("x-b3-traceid", "8448eb211c80319c"),
        ]);
        let c = b3(&map).unwrap();
        assert_eq!(c.trace, Some(TRACE as u64 as u128));
        assert_eq!(c.sampled, Some(false));
        assert_eq!(c.flags.as_deref(), Some("1"));
    }

    #[test]
    fn order_clear_inject_and_legacy_settings() {
        let p = config(
            json!({"header_type":"ignore", "propagation":{
                "extract":["w3c", "b3"], "clear":["traceparent", "x-b3-traceid"],
                "inject":["preserve", "ot", "datadog"], "default_format":"w3c"
            }}),
            false,
        );
        let map = headers(&[
            (
                "traceparent",
                "00-00000000000000000000000000000000-b7ad6b7169203331-01",
            ),
            ("x-b3-traceid", "8448eb211c80319c"),
            ("x-b3-spanid", "b7ad6b7169203331"),
        ]);
        let incoming = p.extract(&map);
        assert_eq!(incoming.format, "b3");
        let request = RequestInfo {
            method: Method::GET,
            scheme: "http".into(),
            host: "localhost".into(),
            path: "/".into(),
            raw_query: None,
            headers: map,
            client_ip: "127.0.0.1".parse().unwrap(),
        };
        let mut up = UpstreamRequest::from_request(&request);
        let mut ids = Map::new();
        p.inject(
            &mut up,
            &mut ids,
            &incoming,
            Outgoing {
                trace: incoming.trace.unwrap(),
                span: SPAN,
                parent: None,
                sampled: Some(false),
            },
        );
        assert!(!up.headers.contains_key("traceparent"));
        assert_eq!(up.headers["x-b3-traceid"], "8448eb211c80319c");
        assert_eq!(up.headers["ot-tracer-traceid"], "8448eb211c80319c");
        assert_eq!(up.headers["x-b3-sampled"], "0");
        assert_eq!(
            Value::Object(ids),
            json!({
                "b3":"8448eb211c80319c", "ot":"8448eb211c80319c", "datadog":"9532127138774266268",
            })
        );

        let p = config(
            json!({"propagation":{"extract":[], "default_format":"b3"}}),
            false,
        );
        assert!(p.extract.is_empty() && p.inject.is_empty());

        let p = config(
            json!({"header_type":"ignore", "default_header_type":"b3-single"}),
            true,
        );
        assert!(p.extract.is_empty());
        assert_eq!(p.inject, ["b3-single"]);
    }

    #[test]
    fn null_header_type_disables_legacy_otel_propagation() {
        let p = config(json!({"header_type":null}), false);
        assert!(p.extract.is_empty() && p.inject.is_empty());

        let value = json!({"header_type":null, "default_header_type":null, "propagation":null});
        let mut reader = ConfigReader::new(&value);
        Propagation::parse(&mut reader, true);
        let errors = reader.finish().unwrap_err();
        for field in [
            "config.header_type",
            "config.default_header_type",
            "config.propagation",
        ] {
            assert!(errors.iter().any(|e| e.path == field));
        }
    }

    #[test]
    fn supplied_propagation_records_require_default_format() {
        let value = json!({"propagation":{"inject":["w3c"], "extract":["b3-single"]}});
        let mut reader = ConfigReader::new(&value);
        Propagation::parse(&mut reader, false);
        let errors = reader.finish().unwrap_err();
        assert!(
            errors
                .iter()
                .any(|e| e.path == "config.propagation.default_format")
        );
        assert!(
            errors
                .iter()
                .any(|e| e.path == "config.propagation.extract[0]")
        );
    }
}
