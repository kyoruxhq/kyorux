use std::net::{IpAddr, SocketAddr};

use kyorux_proxy::Listener;

use super::parse::{Settings, list};

const HTTP_FLAGS: &str = "[ssl] [http2] [proxy_protocol] [deferred] [bind] [reuseport] [backlog=%d+] [ipv6only=on] [ipv6only=off] [so_keepalive=on] [so_keepalive=off] [so_keepalive=%w*:%w*:%d*]";

pub fn parse(settings: &mut Settings, key: &str) -> Result<Vec<Listener>, String> {
    let (listeners, partial) = parse_listeners(key, settings.get(key))?;
    if partial {
        settings.warn(key);
    }
    Ok(listeners)
}

pub fn parse_listeners(key: &str, value: &str) -> Result<(Vec<Listener>, bool), String> {
    let invalid =
        || format!("{key} must be of form: [off] | <ip>:<port> {HTTP_FLAGS}, [... next entry ...]");
    let mut entries = list(value).peekable();
    match entries.peek().copied() {
        Some("off") => return Ok((vec![], false)),
        None => return Err(invalid()),
        _ => {}
    }
    let mut partial = false;
    let mut listeners = Vec::new();
    for entry in entries {
        let mut address = None;
        let mut tls = false;
        let mut http2 = false;
        let mut proxy_protocol = false;
        let mut reuseport = false;
        let mut ipv6_only = None;
        let mut backlog = None;
        for token in entry.split_whitespace() {
            match token {
                "ssl" => tls = true,
                "http2" => http2 = true,
                "proxy_protocol" => proxy_protocol = true,
                "reuseport" => reuseport = true,
                "ipv6only=on" => ipv6_only = Some(true),
                "ipv6only=off" => ipv6_only = Some(false),
                "bind" | "so_keepalive=on" | "so_keepalive=off" => partial = true,
                "deferred" => partial = true,
                flag if flag
                    .strip_prefix("backlog=")
                    .is_some_and(|s| !s.is_empty() && s.bytes().all(|ch| ch.is_ascii_digit())) =>
                {
                    backlog = flag["backlog=".len()..].parse().ok();
                    partial |= backlog.is_none() || !cfg!(target_os = "linux");
                }
                flag if flag
                    .strip_prefix("so_keepalive=")
                    .is_some_and(keepalive_flag) =>
                {
                    partial = true
                }
                _ if address.is_none() => address = Some(token),
                _ => return Err(invalid()),
            }
        }
        let address = normalize_address(address.ok_or_else(invalid)?).ok_or_else(invalid)?;
        listeners.push(Listener {
            address,
            tls,
            http2,
            proxy_protocol,
            reuseport,
            ipv6_only,
            backlog,
        });
    }
    Ok((listeners, partial))
}

fn keepalive_flag(value: &str) -> bool {
    let mut parts = value.split(':');
    let valid_time = |part: &str| {
        part.bytes()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == b'_')
    };
    parts.next().is_some_and(valid_time)
        && parts.next().is_some_and(valid_time)
        && parts
            .next()
            .is_some_and(|part| part.bytes().all(|ch| ch.is_ascii_digit()))
        && parts.next().is_none()
}

fn normalize_address(address: &str) -> Option<String> {
    if let Ok(addr) = address.parse::<SocketAddr>() {
        return Some(addr.to_string());
    }
    let (host, port) = address.rsplit_once(':')?;
    if host.is_empty()
        || host.contains(['"', '\'', '/', '#'])
        || port.is_empty()
        || !port.bytes().all(|ch| ch.is_ascii_digit())
    {
        return None;
    }
    let port: u16 = port.parse().ok()?;
    Some(match host {
        "*" => format!("0.0.0.0:{port}"),
        _ => format!("{host}:{port}"),
    })
}

pub fn resolver_address(value: &str) -> Option<SocketAddr> {
    value.parse().ok().or_else(|| {
        value
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
            .ok()
            .map(|host| SocketAddr::new(host, 53))
    })
}

pub fn admin_exposure(
    listeners: &mut [Listener],
    authenticated: bool,
    exposure: &str,
    redactions: &super::Redactions,
) -> Result<(), String> {
    for listener in listeners {
        let addr = &listener.address;
        let parsed = addr.parse::<SocketAddr>();
        if parsed.as_ref().is_ok_and(|a| a.ip().is_loopback()) {
            continue;
        }
        if let Some((host, port)) = addr.rsplit_once(':')
            && host.eq_ignore_ascii_case("localhost")
        {
            // Pin localhost so a resolver change cannot expose a trusted listener.
            listener.address = format!("127.0.0.1:{port}");
            continue;
        }
        // Kong normalizes IPv6 literals to eight zero-padded groups.
        let expanded;
        let addr = if let Ok(SocketAddr::V6(v6)) = parsed {
            let groups = v6.ip().segments().map(|n| format!("{n:04x}"));
            expanded = format!("[{}]:{}", groups.join(":"), v6.port());
            &expanded
        } else {
            addr
        };
        let msg = if !authenticated {
            if exposure == "error" {
                return Err(format!(
                    "Admin API exposed on {addr} without authentication; enable kyorux_admin_auth, listen on 127.0.0.1, or set kyorux_admin_exposure = warn"
                ));
            }
            format!(
                "Warning: Admin API exposed on {addr} without authentication; anyone who can reach it controls the gateway. Enable kyorux_admin_auth (see docs/specs/admin-api-auth.md)"
            )
        } else if !listener.tls {
            format!(
                "Admin API on {addr} has no TLS; tokens travel in clear unless a load balancer in front terminates TLS on a private network"
            )
        } else {
            continue;
        };
        eprintln!("{}", redactions.redact(&msg));
    }
    Ok(())
}
