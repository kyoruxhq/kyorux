use std::collections::BTreeSet;
use std::time::Duration;

use kyorux_proxy::{AccessRules, HttpLimits, Ingress, ListenerPolicies, TlsPolicy};

use super::parse::{Settings, boolean};

pub(super) const PROPERTIES: &[&str] = &[
    "nginx_http_large_client_header_buffers",
    "nginx_http_client_header_buffer_size",
    "nginx_http_keepalive_timeout",
    "nginx_http_send_timeout",
    "nginx_proxy_large_client_header_buffers",
    "nginx_proxy_client_header_buffer_size",
    "nginx_proxy_keepalive_timeout",
    "nginx_proxy_send_timeout",
    "nginx_admin_large_client_header_buffers",
    "nginx_admin_client_header_buffer_size",
    "nginx_admin_keepalive_timeout",
    "nginx_admin_send_timeout",
    "nginx_status_large_client_header_buffers",
    "nginx_status_client_header_buffer_size",
    "nginx_status_keepalive_timeout",
    "nginx_status_send_timeout",
    "lua_ssl_protocols",
    "nginx_http_lua_ssl_protocols",
    "nginx_http_proxy_ssl_protocols",
    "nginx_http_proxy_ssl_ciphers",
    "nginx_http_proxy_ssl_conf_command",
    "nginx_proxy_proxy_ssl_protocols",
    "nginx_proxy_proxy_ssl_ciphers",
    "nginx_proxy_proxy_ssl_conf_command",
    "nginx_http_grpc_ssl_protocols",
    "nginx_http_grpc_ssl_ciphers",
    "nginx_http_grpc_ssl_conf_command",
    "nginx_proxy_grpc_ssl_protocols",
    "nginx_proxy_grpc_ssl_ciphers",
    "nginx_proxy_grpc_ssl_conf_command",
    "nginx_stream_proxy_ssl_protocols",
    "nginx_stream_proxy_ssl_ciphers",
    "nginx_stream_proxy_ssl_conf_command",
    "nginx_sproxy_proxy_ssl_protocols",
    "nginx_sproxy_proxy_ssl_ciphers",
    "nginx_sproxy_proxy_ssl_conf_command",
    "lua_max_req_headers",
    "lua_max_resp_headers",
    "lua_max_uri_args",
    "lua_max_post_args",
    "nginx_http_allow",
    "nginx_http_deny",
    "nginx_proxy_allow",
    "nginx_proxy_deny",
    "nginx_admin_allow",
    "nginx_admin_deny",
    "nginx_status_allow",
    "nginx_status_deny",
    "nginx_http_client_max_body_size",
    "nginx_proxy_client_max_body_size",
    "nginx_admin_client_max_body_size",
    "nginx_status_client_max_body_size",
    "nginx_admin_client_body_buffer_size",
    "nginx_http_client_body_timeout",
    "nginx_proxy_client_body_timeout",
    "nginx_admin_client_body_timeout",
    "nginx_status_client_body_timeout",
    "nginx_http_client_header_timeout",
    "nginx_proxy_client_header_timeout",
    "nginx_admin_client_header_timeout",
    "nginx_status_client_header_timeout",
    "nginx_http_keepalive_requests",
    "nginx_proxy_keepalive_requests",
    "nginx_admin_keepalive_requests",
    "nginx_status_keepalive_requests",
    "ssl_cipher_suite",
    "ssl_protocols",
    "ssl_ciphers",
    "ssl_prefer_server_ciphers",
    "ssl_dhparam",
    "nginx_http_ssl_protocols",
    "nginx_http_ssl_ciphers",
    "nginx_http_ssl_prefer_server_ciphers",
    "nginx_http_ssl_dhparam",
    "nginx_stream_ssl_protocols",
    "nginx_stream_ssl_ciphers",
    "nginx_stream_ssl_prefer_server_ciphers",
    "nginx_stream_ssl_dhparam",
    "nginx_proxy_ssl_protocols",
    "nginx_proxy_ssl_ciphers",
    "nginx_proxy_ssl_prefer_server_ciphers",
    "nginx_proxy_ssl_dhparam",
    "nginx_sproxy_ssl_protocols",
    "nginx_sproxy_ssl_ciphers",
    "nginx_sproxy_ssl_prefer_server_ciphers",
    "nginx_sproxy_ssl_dhparam",
    "nginx_admin_ssl_protocols",
    "nginx_admin_ssl_ciphers",
    "nginx_admin_ssl_prefer_server_ciphers",
    "nginx_admin_ssl_dhparam",
    "nginx_status_ssl_protocols",
    "nginx_status_ssl_ciphers",
    "nginx_status_ssl_prefer_server_ciphers",
    "nginx_status_ssl_dhparam",
];

fn size(settings: &Settings, name: &str) -> Result<usize, String> {
    parse_size(name, settings.get(name))
}

fn parse_size(name: &str, value: &str) -> Result<usize, String> {
    let (digits, scale) = match value.as_bytes().last() {
        Some(b'k' | b'K') => (&value[..value.len() - 1], 1024),
        Some(b'm' | b'M') => (&value[..value.len() - 1], 1024 * 1024),
        _ => (value, 1),
    };
    digits
        .parse::<usize>()
        .ok()
        .filter(|_| digits.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|n| n.checked_mul(scale))
        .filter(|n| *n <= isize::MAX as usize)
        .ok_or_else(|| format!("{name}: expected bytes or a size with a K or M suffix"))
}

fn timeout(settings: &Settings, key: &str) -> Result<Option<Duration>, String> {
    if !settings.has(key) {
        return Ok(None);
    }
    let raw = settings.get(key);
    let mut total = 0u64;
    let mut rest = raw;
    let invalid = || format!("{key}: invalid nginx time");
    while !rest.is_empty() {
        let count = rest.bytes().take_while(u8::is_ascii_digit).count();
        let number = rest[..count].parse::<u64>().map_err(|_| invalid())?;
        rest = &rest[count..];
        let (scale, suffix) = match rest.as_bytes().first() {
            Some(b'm') if rest.starts_with("ms") => (1, 2),
            Some(b's') => (1000, 1),
            Some(b'm') => (60_000, 1),
            Some(b'h') => (3_600_000, 1),
            Some(b'd') => (86_400_000, 1),
            None => (1000, 0),
            _ => return Err(invalid()),
        };
        total = number
            .checked_mul(scale)
            .and_then(|n| n.checked_add(total))
            .ok_or_else(invalid)?;
        rest = rest[suffix..].trim_start();
    }
    if raw.is_empty() || total > i64::MAX as u64 {
        return Err(invalid());
    }
    Ok(Some(Duration::from_millis(total)))
}

fn http(settings: &Settings, server: &str) -> Result<HttpLimits, String> {
    let directive = |name: &str| {
        let key = format!("nginx_{server}_{name}");
        if settings.has(&key) || server == "admin" && name == "client_max_body_size" {
            key
        } else {
            format!("nginx_http_{name}")
        }
    };
    let body = size(settings, &directive("client_max_body_size"))?;
    let keepalive = directive("keepalive_requests");
    let keepalive_requests = if settings.has(&keepalive) {
        let count = settings
            .get(&keepalive)
            .parse::<u32>()
            .map_err(|_| format!("{keepalive}: invalid request count"))?;
        Some(count.saturating_sub(1))
    } else {
        None
    };
    let small = directive("client_header_buffer_size");
    let large = directive("large_client_header_buffers");
    let header_buffer = if settings.has(&small) {
        size(settings, &small)?
    } else {
        1024
    };
    let (large_buffers, large_buffer) = if settings.has(&large) {
        let mut words = settings.get(&large).split_whitespace();
        let invalid = || format!("{large}: expected a count and a buffer size");
        let count = words
            .next()
            .and_then(|n| n.parse::<usize>().ok())
            .ok_or_else(invalid)?;
        let bytes = parse_size(&large, words.next().ok_or_else(invalid)?)?;
        if words.next().is_some()
            || count == 0
            || bytes < 1024
            || count.checked_mul(bytes).is_none_or(|n| n > 1048575)
        {
            return Err(invalid());
        }
        (count, bytes)
    } else {
        (4, 8192)
    };
    if header_buffer == 0 || header_buffer > 1048575 {
        return Err(format!(
            "{small}: expected a size between 1 and 1048575 bytes"
        ));
    }
    Ok(HttpLimits {
        header_buffer,
        large_buffers,
        large_buffer,
        idle_timeout: timeout(settings, &directive("keepalive_timeout"))?
            .unwrap_or(Duration::from_secs(60)),
        send_timeout: timeout(settings, &directive("send_timeout"))?
            .unwrap_or(Duration::from_secs(60)),
        body: if body == 0 { usize::MAX } else { body },
        buffer: if server == "admin" {
            size(settings, "nginx_admin_client_body_buffer_size")?
        } else {
            8192
        },
        body_timeout: timeout(settings, &directive("client_body_timeout"))?,
        header_timeout: timeout(settings, &directive("client_header_timeout"))?,
        keepalive_requests,
    })
}

fn tls(
    settings: &Settings,
    server: &str,
    warnings: &mut BTreeSet<String>,
) -> Result<TlsPolicy, String> {
    let suite = settings.get("ssl_cipher_suite");
    let parent = if server == "sproxy" { "stream" } else { "http" };
    let directive = |name: &str, fallback: &str, inherit: bool| {
        let local = format!("nginx_{server}_{name}");
        let shared = format!("nginx_{parent}_{name}");
        if settings.has(&local) {
            (local.clone(), settings.get(&local).to_owned())
        } else if inherit && settings.has(&shared) {
            (shared.clone(), settings.get(&shared).to_owned())
        } else {
            (name.to_owned(), fallback.to_owned())
        }
    };
    let custom = suite == "custom";
    let default_protocols = match suite {
        "modern" => "TLSv1.3",
        "old" => "TLSv1 TLSv1.1 TLSv1.2 TLSv1.3",
        "fips" => "TLSv1.2",
        "custom" => settings.get("ssl_protocols"),
        _ => "TLSv1.2 TLSv1.3",
    };
    let default_ciphers = if custom {
        settings.get("ssl_ciphers")
    } else {
        TlsPolicy::suite_ciphers(suite)
    };
    let default_prefer = match suite {
        "custom" => settings.get("ssl_prefer_server_ciphers"),
        "old" | "fips" => "on",
        _ => "off",
    };
    let default_dh = match suite {
        "custom" | "old" => settings.get("ssl_dhparam"),
        "intermediate" => "ffdhe2048",
        _ => "",
    };
    if !custom {
        for (name, effective) in [
            ("ssl_protocols", default_protocols),
            ("ssl_ciphers", default_ciphers),
            ("ssl_prefer_server_ciphers", default_prefer),
            ("ssl_dhparam", default_dh),
        ] {
            if name == "ssl_dhparam" && suite == "old" {
                continue;
            }
            for key in [name.to_owned(), format!("nginx_{parent}_{name}")] {
                // Modern supplies no shared ssl_ciphers directive. nginx
                // can still inherit one into a server with its own protocols.
                if suite == "modern" && name == "ssl_ciphers" && key != name {
                    continue;
                }
                if !settings.has(&key) {
                    continue;
                }
                let value = settings.get(&key);
                let equal = match name {
                    "ssl_protocols" => {
                        value.split_whitespace().collect::<BTreeSet<_>>()
                            == effective.split_whitespace().collect()
                    }
                    "ssl_prefer_server_ciphers" => {
                        matches!(value, "on" | "off" | "true" | "false")
                            && boolean(value) == boolean(effective)
                    }
                    _ => value == effective,
                };
                if !equal {
                    warnings.insert(format!("Warning: {key}: has no effect with ssl_cipher_suite = {suite}, use ssl_cipher_suite = custom or modern"));
                }
            }
        }
    }
    let (protocol_key, protocols) = directive("ssl_protocols", default_protocols, custom);
    let (cipher_key, ciphers) =
        directive("ssl_ciphers", default_ciphers, custom || suite == "modern");
    if ciphers.is_empty() && settings.has(&cipher_key) && (custom || cipher_key != "ssl_ciphers") {
        return Err(format!("{cipher_key}: empty cipher list"));
    }
    let (prefer_key, prefer) = directive("ssl_prefer_server_ciphers", default_prefer, custom);
    if !matches!(prefer.as_str(), "on" | "off" | "true" | "false") {
        return Err(format!("{prefer_key}: expected on or off"));
    }
    let (dh_key, dh) = directive("ssl_dhparam", default_dh, custom || suite == "old");
    if dh.is_empty()
        && settings.has(&dh_key)
        && (custom || suite == "old" || dh_key != "ssl_dhparam")
    {
        return Err(format!("{dh_key}: empty DH parameters"));
    }
    TlsPolicy::new(
        suite,
        &protocols,
        &ciphers,
        boolean(&prefer),
        &dh,
        |name, reason| {
            let key = if name == "ssl_ciphers" {
                &cipher_key
            } else {
                &protocol_key
            };
            warnings.insert(format!("Warning: {key}: {reason}"));
        },
    )
    .map_err(|error| format!("{protocol_key}, {cipher_key}, {dh_key} ({suite}): {error:#}"))
}

pub(super) fn client(
    settings: &Settings,
    server: &str,
    parent: &str,
    module: &str,
    warnings: &mut BTreeSet<String>,
) -> Result<Option<kyorux_pdk::ClientTls>, String> {
    let directive = |suffix: &str| {
        let local = format!("nginx_{server}_{module}_ssl_{suffix}");
        if settings.has(&local) {
            local
        } else {
            format!("nginx_{parent}_{module}_ssl_{suffix}")
        }
    };
    let mut protocols = directive("protocols");
    let mut cipher = directive("ciphers");
    let command = directive("conf_command");
    let old = settings.get("ssl_cipher_suite") == "old";
    if module == "lua" && !settings.has(&protocols) {
        protocols = "lua_ssl_protocols".into();
    }
    if module != "lua"
        && !old
        && ![&protocols, &cipher, &command]
            .iter()
            .any(|key| settings.has(key))
    {
        return Ok(None);
    }
    let versions = if settings.has(&protocols) || module == "lua" {
        settings.get(&protocols)
    } else {
        "TLSv1.2 TLSv1.3"
    };
    let mut ciphers = if settings.has(&cipher) {
        settings.get(&cipher)
    } else {
        "DEFAULT"
    };
    if ciphers.is_empty() {
        return Err(format!("{cipher}: empty cipher list"));
    }
    let mut suites = None;
    if settings.has(&command) && module != "lua" {
        let value = settings.get(&command);
        let (name, argument) = value.split_once(char::is_whitespace).unwrap_or((value, ""));
        let argument = argument.trim();
        if argument.is_empty() || argument.contains('\0') {
            return Err(format!("{command}: expected an OpenSSL command and value"));
        }
        match name {
            "CipherString" => {
                if settings.has(&cipher) && argument != ciphers {
                    warnings.insert(format!("Warning: {cipher}: overridden by {command}"));
                }
                ciphers = argument;
                cipher = command.clone();
            }
            "Ciphersuites" => suites = Some(argument.to_owned()),
            _ => {
                warnings.insert(format!(
                    "Warning: {command}: unsupported OpenSSL command {name}"
                ));
            }
        }
    } else if old {
        ciphers = "DEFAULT:@SECLEVEL=0";
    }
    let policy = TlsPolicy::new("custom", versions, ciphers, false, "", |name, reason| {
        let key = if name == "ssl_ciphers" {
            &cipher
        } else {
            &protocols
        };
        warnings.insert(format!("Warning: {key}: {reason}"));
    })
    .map_err(|error| format!("{protocols}, {cipher}: {error:#}"))?;
    policy
        .client(suites)
        .map(Some)
        .map_err(|error| format!("{command}: {error:#}"))
}

pub(super) fn resolve(
    settings: &Settings,
    warnings: &mut BTreeSet<String>,
) -> Result<(Ingress, ListenerPolicies), String> {
    let access = |server: &str| {
        let context = if settings.has(&format!("nginx_{server}_allow"))
            || settings.has(&format!("nginx_{server}_deny"))
        {
            server
        } else {
            "http"
        };
        AccessRules::parse(
            settings.get(&format!("nginx_{context}_allow")),
            settings.get(&format!("nginx_{context}_deny")),
        )
        .map(std::sync::Arc::new)
        .map_err(|name| format!("nginx_{context}_{name}: expected an IP, CIDR, all or unix:"))
    };
    let ingress = Ingress {
        proxy_access: access("proxy")?,
        admin_access: access("admin")?,
        status_access: access("status")?,
        proxy: http(settings, "proxy")?,
        admin: http(settings, "admin")?,
        status: http(settings, "status")?,
        allow_debug_header: boolean(settings.get("allow_debug_header")),
    };
    let tls = if PROPERTIES.iter().any(|key| {
        key.contains("ssl_")
            && !key.contains("_proxy_proxy_ssl_")
            && !key.contains("_http_proxy_ssl_")
            && !key.contains("_stream_proxy_ssl_")
            && !key.contains("_sproxy_proxy_ssl_")
            && !key.contains("_grpc_ssl_")
            && !key.contains("lua_ssl_")
            && settings.has(key)
    }) {
        ListenerPolicies {
            proxy: tls(settings, "proxy", warnings)?,
            stream: tls(settings, "sproxy", warnings)?,
            admin: tls(settings, "admin", warnings)?,
            status: tls(settings, "status", warnings)?,
        }
    } else {
        ListenerPolicies::default()
    };
    Ok((ingress, tls))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn size_precedence_and_zero() {
        let limits = |input| {
            let settings = Settings::merge(input, true, false, []);
            resolve(&settings, &mut BTreeSet::new()).unwrap().0
        };
        let default = limits("");
        assert_eq!(default.proxy.body, 100 * 1024 * 1024);
        assert_eq!(default.admin.body, 10 * 1024 * 1024);
        let explicit = limits(
            "client_max_body_size = 1k\nnginx_http_client_max_body_size = 4K\nnginx_proxy_client_max_body_size = 0\nnginx_admin_client_max_body_size = 12M",
        );
        assert_eq!(explicit.proxy.body, usize::MAX);
        assert_eq!(explicit.status.body, 4096);
        assert_eq!(explicit.admin.body, 12 * 1024 * 1024);
        assert_eq!(
            limits("client_max_body_size = 1m").proxy.body,
            default.proxy.body
        );
        assert_eq!(
            limits("nginx_client_max_body_size = 1024").proxy.body,
            default.proxy.body
        );
    }
}
