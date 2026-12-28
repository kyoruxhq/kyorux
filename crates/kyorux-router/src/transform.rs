use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::{
    HEADER_PREFIX, HOST, MAX_EXPRESSION_PRIORITY, METHOD, NetworkSpec, PATH, PORT, RouteSpec,
    RouterFlavor,
};

pub(super) const MAX_REGEX_BYTES: usize = 8192;

pub(crate) fn validate(route: &RouteSpec, flavor: RouterFlavor) -> Result<(), String> {
    let expressions = flavor == RouterFlavor::Expressions;
    let traditional = flavor == RouterFlavor::Traditional;
    let grpc = route
        .protocols
        .iter()
        .any(|p| matches!(p.as_str(), "grpc" | "grpcs"));
    for (field, present, supported) in [
        ("expression", route.expression.is_some(), expressions),
        ("priority", route.priority != 0, expressions),
        ("sources", !route.sources.is_empty(), expressions),
        ("destinations", !route.destinations.is_empty(), expressions),
    ] {
        if present && !supported {
            return Err(format!("unsupported field {field}"));
        }
    }
    if !matches!(route.path_handling.as_str(), "v0" | "v1") {
        return Err(format!(
            "unsupported path_handling {:?}",
            route.path_handling
        ));
    }
    if route.protocols.is_empty() {
        return Err("protocols must contain http, https, grpc or grpcs".into());
    }
    for protocol in &route.protocols {
        if !matches!(protocol.as_str(), "http" | "https" | "grpc" | "grpcs") {
            return Err(format!("unsupported route protocol {protocol:?}"));
        }
    }
    let hosts = route.hosts.as_deref().unwrap_or_default();
    let has_conditions = !hosts.is_empty()
        || !route.methods.is_empty()
        || !route.paths.is_empty()
        || !route.headers.is_empty()
        || !route.snis.is_empty()
        || !route.sources.is_empty()
        || !route.destinations.is_empty();
    if let Some(expression) = &route.expression {
        if expression.trim().is_empty() {
            return Err("expression must not be empty".into());
        }
        if has_conditions {
            return Err("expression cannot be combined with hosts, methods, paths, headers, snis, sources or destinations".into());
        }
        if route.regex_priority != 0 {
            return Err("expression cannot be combined with regex_priority".into());
        }
    } else {
        if route.priority != 0 {
            return Err("priority requires expression".into());
        }
        if !has_conditions {
            return Err("requires at least one route matching field".into());
        }
    }
    if !(0..=MAX_EXPRESSION_PRIORITY).contains(&route.priority) {
        return Err(format!(
            "priority must be between 0 and {MAX_EXPRESSION_PRIORITY}"
        ));
    }
    let http = route
        .protocols
        .iter()
        .any(|p| matches!(p.as_str(), "http" | "https"));
    if grpc && http {
        return Err("HTTP and gRPC route protocols are mutually exclusive".into());
    }
    if !route.snis.is_empty()
        && !route
            .protocols
            .iter()
            .any(|protocol| matches!(protocol.as_str(), "https" | "grpcs"))
    {
        return Err("snis requires https or grpcs in protocols".into());
    }
    for (name, constraints) in [
        ("sources", &route.sources),
        ("destinations", &route.destinations),
    ] {
        for constraint in constraints {
            if constraint.ip.is_none() && constraint.port.is_none() {
                return Err(format!("{name} entry requires ip or port"));
            }
            if let Some(ip) = &constraint.ip
                && network_ip(ip).is_none()
            {
                return Err(format!("{name} has invalid IP address or CIDR {ip:?}"));
            }
        }
    }
    for value in hosts {
        let (host, _) = split_host_port(value);
        let literal = host
            .strip_prefix('*')
            .or_else(|| host.strip_suffix('*'))
            .unwrap_or(host);
        if literal.is_empty() || literal.contains('*') {
            return Err(format!("invalid host {value:?}"));
        }
    }
    for path in &route.paths {
        if !traditional
            && path
                .strip_prefix('~')
                .is_some_and(|re| re.len() > MAX_REGEX_BYTES)
        {
            return Err(format!("path regex exceeds {MAX_REGEX_BYTES} bytes"));
        }
        if !(path.starts_with('/') || (path.starts_with('~') && path.len() > 1)) {
            return Err(format!("invalid path {path:?}"));
        }
    }
    for (name, values) in &route.headers {
        if name.is_empty()
            || name.eq_ignore_ascii_case("host")
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(format!("invalid header name {name:?}"));
        }
        if !traditional
            && values
                .iter()
                .filter_map(|v| v.strip_prefix("~*"))
                .any(|re| re.len() > MAX_REGEX_BYTES)
        {
            return Err(format!(
                "header {name:?} regex exceeds {MAX_REGEX_BYTES} bytes"
            ));
        }
        if values.is_empty() {
            return Err(format!("header {name:?} has no match values"));
        }
    }
    Ok(())
}

pub(crate) fn path_groups(paths: &[String]) -> Vec<Vec<&str>> {
    if paths.is_empty() {
        return vec![Vec::new()];
    }

    let mut groups = Vec::<Vec<&str>>::new();
    let mut indices = HashMap::new();
    for path in paths {
        let key = (!path.starts_with('~')).then_some(path.len());
        let index = *indices.entry(key).or_insert_with(|| {
            groups.push(Vec::new());
            groups.len() - 1
        });
        groups[index].push(path);
    }
    groups
}

pub(crate) fn matcher(route: &RouteSpec, paths: &[&str]) -> (String, u64) {
    let mut conditions = Vec::new();
    let hosts = route.hosts.as_deref().unwrap_or_default();
    if !route.snis.is_empty() {
        let compare_snis = any_of(route.snis.iter().map(|sni| {
            let sni = sni.strip_suffix('.').unwrap_or(sni);
            edge_wildcard("tls.sni", sni)
        }));
        conditions.push(format!(r#"(net.protocol != "https" || {compare_snis})"#));
    }
    for (endpoint, constraints) in [("src", &route.sources), ("dst", &route.destinations)] {
        if !constraints.is_empty() {
            conditions.push(any_of(
                constraints
                    .iter()
                    .map(|net| network_condition(endpoint, net)),
            ));
        }
    }
    if !route.methods.is_empty() {
        conditions.push(any_of(
            route
                .methods
                .iter()
                .map(|method| compare(METHOD, "==", method)),
        ));
    }
    if !hosts.is_empty() {
        conditions.push(any_of(hosts.iter().map(|value| {
            let (host, port) = split_host_port(value);
            let host = edge_wildcard(HOST, host);
            match port {
                Some(port) => format!("({host} && {PORT} == {port})"),
                None => host,
            }
        })));
    }
    if !paths.is_empty() {
        conditions.push(any_of(paths.iter().map(
            |path| match path.strip_prefix('~') {
                Some(regex) => compare(PATH, "~", &format!("^{}", regex.replace("?<", "?P<"))),
                None => compare(PATH, "^=", path),
            },
        )));
    }

    let weight = conditions.len() + usize::from(!route.headers.is_empty());
    let plain_host_only = route.hosts.is_some() && hosts.iter().all(|host| !host.contains('*'));
    let header_count = route.headers.len().min(255);
    let regex = paths.first().is_some_and(|path| path.starts_with('~'));
    let path_priority = if regex {
        (1 << 51) | ((route.regex_priority as u64) << 19)
    } else {
        paths.first().map_or(0, |path| path.len() as u64 & 0x7_FFFF)
    };
    // Higher bits take precedence over every path-specific comparison.
    let priority = ((weight as u64) << 61)
        | (u64::from(plain_host_only) << 60)
        | ((header_count as u64) << 52)
        | path_priority;

    for (name, values) in &route.headers {
        let field = format!("any(lower({}))", header_field(name));
        conditions.push(any_of(values.iter().map(|value| {
            let value = value.to_ascii_lowercase();
            match value.strip_prefix("~*") {
                Some(regex) => compare(&field, "~", regex),
                None => compare(&field, "==", &value),
            }
        })));
    }
    (conditions.join(" && "), priority)
}

pub(super) fn edge_wildcard(field: &str, value: &str) -> String {
    if let Some(suffix) = value.strip_prefix('*') {
        compare(field, "=^", suffix)
    } else if let Some(prefix) = value.strip_suffix('*') {
        compare(field, "^=", prefix)
    } else {
        compare(field, "==", value)
    }
}

pub(super) fn network_condition(endpoint: &str, constraint: &NetworkSpec) -> String {
    let mut conditions = Vec::new();
    if let Some(ip) = &constraint.ip {
        let (addr, prefix) = network_ip(ip).expect("validated network");
        conditions.push(match prefix {
            Some(prefix) => format!("net.{endpoint}.ip in {addr}/{prefix}"),
            None => format!("net.{endpoint}.ip == {addr}"),
        });
    }
    if let Some(port) = constraint.port {
        conditions.push(format!("net.{endpoint}.port == {port}"));
    }
    format!("({})", conditions.join(" && "))
}

pub(super) fn network_ip(value: &str) -> Option<(IpAddr, Option<u8>)> {
    let Some((addr, length)) = value.split_once('/') else {
        return Some((value.parse().ok()?, None));
    };
    let length: u8 = length.parse().ok()?;
    let addr = match addr.parse().ok()? {
        IpAddr::V4(addr) if length <= 32 => {
            let mask = u32::MAX.checked_shl(32 - u32::from(length)).unwrap_or(0);
            Ipv4Addr::from(u32::from(addr) & mask).into()
        }
        IpAddr::V6(addr) if length <= 128 => {
            let mask = u128::MAX.checked_shl(128 - u32::from(length)).unwrap_or(0);
            Ipv6Addr::from(u128::from(addr) & mask).into()
        }
        _ => return None,
    };
    Some((addr, Some(length)))
}

pub(crate) fn header_field(name: &str) -> String {
    format!(
        "{HEADER_PREFIX}{}",
        name.to_ascii_lowercase().replace('-', "_")
    )
}

pub(crate) fn split_host_port(value: &str) -> (&str, Option<u16>) {
    if let Some((host, port)) = value.split_once(':')
        && let Ok(port) = port.parse()
    {
        return (host, Some(port));
    }
    (value, None)
}

pub(super) fn any_of(conditions: impl Iterator<Item = String>) -> String {
    format!("({})", conditions.collect::<Vec<_>>().join(" || "))
}

pub(super) fn compare(field: &str, operator: &str, value: &str) -> String {
    if value.contains("\"#") {
        let value = value.replace('\\', "\\\\").replace('"', "\\\"");
        format!("{field} {operator} \"{value}\"")
    } else {
        format!("{field} {operator} r#\"{value}\"#")
    }
}
