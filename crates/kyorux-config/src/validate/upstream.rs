use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use serde_json::Value;

use super::{
    Config, ConfigErrors, Entry, Fields, Index, field_path, valid_host, valid_service_path,
};
use crate::{
    ActiveHealthcheck, Algorithm, CheckThresholds, HashInput, Healthchecks, Target, Upstream, Uuid,
};

pub(super) fn normalize(
    config: &mut Config,
    upstreams: Vec<Entry>,
    mut targets: Vec<Entry>,
    now: Duration,
    errors: &mut ConfigErrors,
    certificates: &Index,
) {
    let mut upstream_index = Index::default();
    for entry in upstreams {
        let Some(mut f) = Fields::new(entry.value, entry.path, errors) else {
            continue;
        };
        let name = f.required_string("name").unwrap_or_default();
        if !valid_host(&name, false)
            || name.contains(['[', ':'])
            || name.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        {
            f.error("name", "expected a hostname without a port");
        }
        let id = f.id("upstreams", Some(&name));
        upstream_index.insert(&mut f, id, "name", Some(&name));
        let mut algorithm = match f.string("algorithm").as_deref() {
            None | Some("round-robin") => Algorithm::RoundRobin,
            Some("consistent-hashing") => Algorithm::ConsistentHashing,
            Some("least-connections") => Algorithm::LeastConnections,
            Some("latency") => Algorithm::Latency,
            Some(_) => {
                f.error(
                    "algorithm",
                    "expected round-robin, consistent-hashing, least-connections or latency",
                );
                Algorithm::RoundRobin
            }
        };
        let (hash_on, hash_fallback) = hash_inputs(&mut f, &mut algorithm);
        let host_header = f.string("host_header");
        if host_header
            .as_ref()
            .is_some_and(|host| !valid_host(host, true))
        {
            f.error(
                "host_header",
                "expected a hostname or IP with optional port",
            );
        }
        let client_certificate = f.reference("client_certificate", certificates, None);
        let use_srv_name = f.boolean("use_srv_name", false);
        let slots = f.integer("slots", 10_000, 10, 65_536) as usize;
        let healthchecks = healthchecks(&mut f);
        config.upstreams.push(Upstream {
            id,
            name,
            algorithm,
            hash_on,
            hash_fallback,
            slots,
            healthchecks,
            host_header,
            client_certificate,
            use_srv_name,
            tags: f.tags(),
            created_at: f.created_at(now.as_secs() as i64),
            updated_at: f.updated_at(now.as_secs() as i64),
        });
        targets.extend(f.children("targets", Some(("upstream", id))));
        f.finish();
    }

    let mut target_index = Index::default();
    let now = now.as_millis() as f64 / 1000.0;
    for entry in targets {
        let Some(mut f) = Fields::new(entry.value, entry.path, errors) else {
            continue;
        };
        let raw = f.required_string("target").unwrap_or_default();
        let seed = match (f.values.get("upstream"), entry.parent) {
            (Some(Value::String(reference)), _) => format!("targets:*:{reference}:{raw}"),
            (Some(Value::Object(_)), _) => format!("targets:*:{raw}"),
            (_, Some((_, id))) => format!("targets:*:{id}:{raw}"),
            _ => String::new(),
        };
        let upstream = f.reference("upstream", &upstream_index, entry.parent);
        if upstream.is_none() {
            f.error("upstream", "expected a declared upstream");
        }
        let id = f.id("targets", Some(&seed));
        target_index.insert(&mut f, id, "target", None);
        let (host, port) = target_address(&raw).unwrap_or_else(|| {
            f.error("target", "expected a hostname or IP with optional port");
            (String::new(), 8000)
        });
        let created_at = number(&mut f, "created_at", now, 0.0, f64::MAX);
        number(&mut f, "updated_at", now, 0.0, f64::MAX);
        let updated_at = now;
        config.targets.push(Target {
            id,
            upstream: upstream.unwrap_or(Uuid::nil()),
            host,
            port,
            weight: f.integer("weight", 100, 0, 65_535) as u16,
            tags: f.tags(),
            created_at,
            updated_at,
        });
        f.finish();
    }
}

/// Normalize a Kong target authority, including its default port.
pub fn target_address(raw: &str) -> Option<(String, u16)> {
    if !valid_host(raw, true) {
        return None;
    }
    let (host, port) = if let Some(raw) = raw.strip_prefix('[') {
        let (host, suffix) = raw.split_once(']')?;
        (host, suffix.strip_prefix(':'))
    } else if raw.matches(':').count() == 1 {
        let (host, port) = raw.split_once(':')?;
        (host, Some(port))
    } else {
        (raw, None)
    };
    let host = if let Ok(ip) = host.parse::<Ipv6Addr>() {
        let expanded = ip.segments().map(|n| format!("{n:04x}")).join(":");
        format!("[{expanded}]")
    } else if host.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        let octets: Vec<u8> = host
            .split('.')
            .map(str::parse)
            .collect::<Result<_, _>>()
            .ok()?;
        Ipv4Addr::from(<[u8; 4]>::try_from(octets).ok()?).to_string()
    } else {
        host.to_owned()
    };
    Some((
        host,
        port.map_or(8000, |port| port.parse().expect("validated port")),
    ))
}

fn hash_inputs(f: &mut Fields<'_>, algorithm: &mut Algorithm) -> (HashInput, HashInput) {
    let primary = f.string("hash_on");
    let fallback = f.string("hash_fallback");
    let primary = if matches!(algorithm, Algorithm::LeastConnections | Algorithm::Latency) {
        "none"
    } else if let Some(primary) = primary.as_deref() {
        *algorithm = if primary == "none" {
            Algorithm::RoundRobin
        } else {
            Algorithm::ConsistentHashing
        };
        primary
    } else {
        "none"
    };
    let fallback = fallback.as_deref().unwrap_or("none");
    if (matches!(primary, "none" | "cookie") && fallback != "none")
        || (matches!(primary, "consumer" | "ip" | "path") && primary == fallback)
    {
        f.error("hash_fallback", "incompatible with hash_on");
    }
    let cookie = f.string("hash_on_cookie");
    if cookie.as_deref().is_some_and(|name| {
        !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
    }) {
        f.error("hash_on_cookie", "expected an HTTP cookie token");
    }
    let path = path(f, "hash_on_cookie_path");
    let on = hash_fields(f, "hash_on", primary, cookie.as_ref(), &path);
    let fallback = hash_fields(f, "hash_fallback", fallback, cookie.as_ref(), &path);
    for (field, primary, fallback) in [
        ("hash_fallback_header", on.1, fallback.1),
        ("hash_fallback_query_arg", on.2, fallback.2),
        ("hash_fallback_uri_capture", on.3, fallback.3),
    ] {
        if primary.is_some() && primary == fallback {
            f.error(field, "must differ from the primary hash field");
        }
    }
    (on.0, fallback.0)
}

fn hash_fields(
    f: &mut Fields<'_>,
    field: &str,
    mode: &str,
    cookie: Option<&String>,
    path: &str,
) -> (HashInput, Option<String>, Option<String>, Option<String>) {
    let header_field = format!("{field}_header");
    let query_field = format!("{field}_query_arg");
    let capture_field = format!("{field}_uri_capture");
    let header = f.string(&header_field);
    let query = f.string(&query_field);
    let capture = f.string(&capture_field);
    if header
        .as_deref()
        .is_some_and(|name| !valid_header_name(name))
    {
        f.error(&header_field, "expected a valid header name");
    }
    let mut required = |field: &str, value: Option<&String>| {
        value.cloned().unwrap_or_else(|| {
            f.error(field, "required for the selected hash input");
            String::new()
        })
    };
    let input = match mode {
        "none" => HashInput::None,
        "consumer" => HashInput::Consumer,
        "ip" => HashInput::Ip,
        "header" => {
            HashInput::Header(required(&header_field, header.as_ref()).to_ascii_lowercase())
        }
        "cookie" => HashInput::Cookie {
            name: required("hash_on_cookie", cookie),
            path: path.into(),
        },
        "path" => HashInput::Path,
        "query_arg" => HashInput::QueryArg(required(&query_field, query.as_ref())),
        "uri_capture" => HashInput::UriCapture(required(&capture_field, capture.as_ref())),
        _ => {
            f.error(field, "unknown hash input");
            HashInput::None
        }
    };
    (input, header, query, capture)
}

fn path(f: &mut Fields<'_>, name: &str) -> String {
    let value = f.string(name).unwrap_or_else(|| "/".into());
    if !valid_service_path(&value) {
        f.error(
            name,
            "expected a URL path starting with '/' and without empty segments",
        );
    }
    value
}

fn valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn number(f: &mut Fields<'_>, field: &str, default: f64, min: f64, max: f64) -> f64 {
    match f.take(field) {
        None => default,
        Some(value) => value
            .as_f64()
            .filter(|n| (min..=max).contains(n))
            .unwrap_or_else(|| {
                f.error(field, &format!("expected a number between {min} and {max}"));
                default
            }),
    }
}

fn record<T>(f: &mut Fields<'_>, field: &str, parse: impl FnOnce(&mut Fields<'_>) -> T) -> T {
    let value = f
        .take(field)
        .unwrap_or_else(|| Value::Object(Default::default()));
    let path = field_path(&f.path, field);
    let values = match value {
        Value::Object(values) => values,
        _ => {
            f.error(field, "expected an object");
            Default::default()
        }
    };
    let mut child = Fields {
        values,
        path,
        errors: f.errors,
    };
    let parsed = parse(&mut child);
    child.finish();
    parsed
}

fn healthchecks(f: &mut Fields<'_>) -> Healthchecks {
    record(f, "healthchecks", |f| {
        let threshold = number(f, "threshold", 0.0, 0.0, 100.0);
        let active = record(f, "active", |f| {
            let kind = f.string("type").unwrap_or_else(|| "http".into());
            if !matches!(kind.as_str(), "http" | "tcp" | "https" | "grpc" | "grpcs") {
                f.error("type", "expected http, tcp, https, grpc or grpcs");
            }
            let https_sni = f.string("https_sni");
            if https_sni
                .as_deref()
                .is_some_and(|name| !valid_host(name, false))
            {
                f.error("https_sni", "expected a hostname without a port");
            }
            let https_verify_certificate = f.boolean("https_verify_certificate", true);
            let (thresholds, healthy_interval, unhealthy_interval) = thresholds(f, true);
            ActiveHealthcheck {
                kind,
                https_sni,
                https_verify_certificate,
                timeout: Duration::from_secs_f64(number(f, "timeout", 1.0, 0.0, 65535.0)),
                concurrency: f.integer("concurrency", 10, 1, 1 << 31) as usize,
                http_path: path(f, "http_path"),
                headers: probe_headers(f),
                healthy_interval,
                unhealthy_interval,
                thresholds,
            }
        });
        let (passive_type, passive) = record(f, "passive", |f| {
            let passive_type = f.string("type").unwrap_or_else(|| "http".into());
            if !matches!(passive_type.as_str(), "http" | "https" | "tcp") {
                f.error(
                    "type",
                    "only HTTP, HTTPS and TCP passive checks are supported",
                );
            }
            (passive_type, thresholds(f, false).0)
        });
        Healthchecks {
            threshold,
            active,
            passive,
            passive_type,
        }
    })
}

fn thresholds(f: &mut Fields<'_>, active: bool) -> (CheckThresholds, Duration, Duration) {
    let healthy: &[u16] = if active {
        &[200, 302]
    } else {
        &[
            200, 201, 202, 203, 204, 205, 206, 207, 208, 226, 300, 301, 302, 303, 304, 305, 306,
            307, 308,
        ]
    };
    let unhealthy: &[u16] = if active {
        &[429, 404, 500, 501, 502, 503, 504, 505]
    } else {
        &[429, 500, 503]
    };
    let interval = |f: &mut Fields<'_>| {
        if active {
            Duration::from_secs_f64(number(f, "interval", 0.0, 0.0, 65535.0))
        } else {
            Duration::ZERO
        }
    };
    let (healthy_statuses, successes, healthy_interval) = record(f, "healthy", |f| {
        (
            statuses(f, healthy),
            f.integer("successes", 0, 0, 255) as u8,
            interval(f),
        )
    });
    let (unhealthy_statuses, tcp_failures, timeouts, http_failures, unhealthy_interval) =
        record(f, "unhealthy", |f| {
            (
                statuses(f, unhealthy),
                f.integer("tcp_failures", 0, 0, 255) as u8,
                f.integer("timeouts", 0, 0, 255) as u8,
                f.integer("http_failures", 0, 0, 255) as u8,
                interval(f),
            )
        });
    (
        CheckThresholds {
            healthy_statuses,
            unhealthy_statuses,
            successes,
            tcp_failures,
            timeouts,
            http_failures,
        },
        healthy_interval,
        unhealthy_interval,
    )
}

fn statuses(f: &mut Fields<'_>, default: &[u16]) -> Vec<u16> {
    let Some(list) = f.list("http_statuses") else {
        return default.to_vec();
    };
    let path = field_path(&f.path, "http_statuses");
    list.iter()
        .enumerate()
        .filter_map(|(i, value)| {
            let status = super::values::integer(value).filter(|n| (100..=999).contains(n));
            if status.is_none() {
                f.errors.push(
                    format!("{path}[{i}]"),
                    "expected an integer between 100 and 999",
                );
            }
            status.map(|n| n as u16)
        })
        .collect()
}

fn probe_headers(f: &mut Fields<'_>) -> BTreeMap<String, Vec<String>> {
    let Some(value) = f.take("headers") else {
        return BTreeMap::new();
    };
    let path = field_path(&f.path, "headers");
    let Value::Object(values) = value else {
        f.error("headers", "expected an object");
        return BTreeMap::new();
    };
    values
        .into_iter()
        .filter_map(|(name, value)| {
            let path = field_path(&path, &name);
            if !valid_header_name(&name) {
                f.errors.push(&path, "expected a valid header name");
            }
            let Value::Array(values) = value else {
                f.errors.push(&path, "expected an array");
                return None;
            };
            let values = values
                .into_iter()
                .enumerate()
                .filter_map(|(i, value)| {
                    if let Value::String(value) = value
                        && value.bytes().all(|b| b == b'\t' || b >= 32 && b != 127)
                    {
                        Some(value)
                    } else {
                        f.errors
                            .push(format!("{path}[{i}]"), "expected a valid header value");
                        None
                    }
                })
                .collect();
            Some((name, values))
        })
        .collect()
}
