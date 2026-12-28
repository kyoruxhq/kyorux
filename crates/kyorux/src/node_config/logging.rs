use std::collections::HashMap;
use std::path::Path;

use kyorux_proxy::node_log::{Format, ListenerLog, LogConfig};

use super::parse::{Settings, boolean};

pub(super) const PROPERTIES: &[&str] = &[
    "proxy_access_log",
    "proxy_error_log",
    "proxy_stream_access_log",
    "proxy_stream_error_log",
    "admin_access_log",
    "admin_error_log",
    "status_access_log",
    "status_error_log",
    "kyorux_access_log_query",
    "nginx_http_log_format",
    "nginx_stream_log_format",
    "nginx_http_lua_shared_dict",
    "nginx_stream_lua_shared_dict",
    "mem_cache_size",
    "resolver_mem_cache_size",
];

pub(super) fn logs(
    settings: &Settings,
    prefix: &Path,
    docker: bool,
) -> Result<[LogConfig; 4], String> {
    let mut formats = [HashMap::new(), HashMap::new()];
    for (index, key) in ["nginx_http_log_format", "nginx_stream_log_format"]
        .into_iter()
        .enumerate()
    {
        if settings.has(key) {
            let (name, format) = Format::declaration(settings.get(key), index == 1)
                .map_err(|error| format!("{key}: {error:#}"))?;
            formats[index].insert(name, format);
        }
    }
    let mut logs = [
        LogConfig::default(),
        LogConfig::default(),
        LogConfig::default(),
        LogConfig::default(),
    ];
    for (index, kind) in ListenerLog::ALL.into_iter().enumerate() {
        let (access_key, error_key) = kind.properties();
        let value = |key, legacy| {
            if settings.node_mode || settings.has(key) {
                settings.get(key)
            } else {
                legacy
            }
        };
        let access = value(access_key, "off");
        let error = value(error_key, "/dev/stdout");
        let access = if docker {
            match access {
                "logs/access.log" | "logs/admin_access.log" => "/dev/stdout",
                "logs/access.log basic" => "/dev/stdout basic",
                _ => access,
            }
        } else {
            access
        };
        let error = if docker && error == "logs/error.log" {
            "/dev/stderr"
        } else {
            error
        };
        logs[index] = LogConfig::parse(
            prefix,
            kind,
            access,
            error,
            boolean(settings.get("kyorux_access_log_query")),
            &formats[usize::from(index == 1)],
        )
        .map_err(|error| format!("{error:#}"))?;
    }
    Ok(logs)
}

pub(super) fn size(property: &str, value: &str) -> Result<usize, String> {
    // ngx_parse_size uses powers of 1024 and accepts bytes, K and M.
    let (digits, multiplier) = match value.as_bytes().last() {
        Some(b'k' | b'K') => (&value[..value.len() - 1], 1024),
        Some(b'm' | b'M') => (&value[..value.len() - 1], 1024 * 1024),
        _ => (value, 1),
    };
    digits
        .parse::<usize>()
        .ok()
        .and_then(|n| n.checked_mul(multiplier))
        .filter(|&n| n >= 8192 && n <= isize::MAX as usize)
        .ok_or_else(|| format!("{property}: invalid shared dictionary size '{value}' (minimum 8k)"))
}

pub(super) fn dict_sizes(settings: &Settings) -> Result<HashMap<String, usize>, String> {
    use kyorux_proxy::node_log::directive_words;

    let entity = size("mem_cache_size", settings.get("mem_cache_size"))?;
    let dns = size(
        "resolver_mem_cache_size",
        settings.get("resolver_mem_cache_size"),
    )?;
    let mut sizes = HashMap::from([
        ("kong_core_db_cache".into(), entity),
        ("kong_db_cache".into(), entity),
        ("stream_kong_core_db_cache".into(), entity),
        ("stream_kong_db_cache".into(), entity),
        ("kong_dns_cache".into(), dns),
        (
            "kyorux_wasm_counters".into(),
            size(
                "kyorux_plugin_counter_size",
                settings.get("kyorux_plugin_counter_size"),
            )?,
        ),
    ]);
    for (key, stream) in [
        ("nginx_http_lua_shared_dict", false),
        ("nginx_stream_lua_shared_dict", true),
    ] {
        if !settings.has(key) {
            continue;
        }
        let mut names = std::collections::HashSet::new();
        for (index, directive) in settings
            .get(key)
            .trim_end_matches(';')
            .split(';')
            .enumerate()
        {
            let words = directive_words(directive).map_err(|error| format!("{key}: {error:#}"))?;
            let (name, bytes) = match (index, words.as_slice()) {
                (0, [name, bytes]) => (name, bytes),
                (_, [directive, name, bytes]) if directive == "lua_shared_dict" => (name, bytes),
                _ => {
                    return Err(format!(
                        "{key}: expected a lua_shared_dict name and size in '{directive}'"
                    ));
                }
            };
            if name.is_empty() || !names.insert(name.clone()) {
                return Err(format!(
                    "{key}: empty or duplicate shared dictionary '{name}'"
                ));
            }
            // Kong's stream zones are conventionally prefixed to keep stores
            // distinct even though both subsystems run in the same process.
            let name = if stream && !name.starts_with("stream_") {
                format!("stream_{name}")
            } else {
                name.clone()
            };
            sizes.insert(name.clone(), size(&format!("{key} {name}"), bytes)?);
        }
    }
    Ok(sizes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configured_dict_sizes_distinguish_http_and_stream_zones() {
        let settings = Settings::merge(
            "mem_cache_size = 8M\nnginx_http_lua_shared_dict = 'prometheus_metrics' 32k; lua_shared_dict kong_rate_limiting_counters 64K\nnginx_stream_lua_shared_dict = stream_prometheus_metrics 16384\n",
            true,
            false,
            [],
        );
        let sizes = dict_sizes(&settings).unwrap();
        assert_eq!(sizes["kong_db_cache"], 8 * 1024 * 1024);
        assert_eq!(sizes["stream_kong_core_db_cache"], 8 * 1024 * 1024);
        assert_eq!(sizes["prometheus_metrics"], 32 * 1024);
        assert_eq!(sizes["stream_prometheus_metrics"], 16 * 1024);
        assert_eq!(sizes["kong_rate_limiting_counters"], 64 * 1024);
    }

    #[test]
    fn invalid_directives_report_the_property() {
        let settings = Settings::merge("nginx_http_lua_shared_dict = counters 1k", true, false, []);
        assert!(
            dict_sizes(&settings)
                .unwrap_err()
                .contains("nginx_http_lua_shared_dict counters")
        );
        let settings = Settings::merge(
            "proxy_access_log = logs/access.log unknown",
            true,
            false,
            [],
        );
        assert!(
            logs(&settings, Path::new("."), false)
                .err()
                .unwrap()
                .contains("proxy_access_log: unknown log format 'unknown'")
        );
    }
}
