//! Version gates and v1 payload downgrades from kong/clustering/compat.
use kyorux_plugins::KONG_VERSION;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashSet};

pub(super) type Version = (u32, u32, u32);

pub(super) fn version(raw: &str) -> Option<Version> {
    let mut parts = raw.split('.');
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    let major = parts.next().filter(|s| digits(s))?.parse().ok()?;
    let minor = parts.next().filter(|s| digits(s))?.parse().ok()?;
    let patch = parts
        .next()?
        .split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse()
        .ok()?;
    Some((major, minor, patch))
}

pub(super) fn accepted(raw: &str) -> Option<Version> {
    let (major, minor, _) = version(KONG_VERSION)?;
    version(raw).filter(|v| v.0 == major && v.1 <= minor)
}

pub(super) fn status(
    configured: &HashSet<String>,
    cp: &BTreeMap<String, String>,
    dp: &BTreeMap<String, Option<Version>>,
) -> &'static str {
    for (name, raw) in cp {
        if !configured.contains(name) {
            continue;
        }
        let Some(plugin) = dp.get(name) else {
            return "plugin_set_incompatible";
        };
        if let (Some((major, minor, _)), Some((dm, dn, _))) = (version(raw), *plugin)
            && !(name == "opentelemetry" && (dm, dn) == (0, 1))
            && (major != dm || minor < dn)
        {
            return "plugin_version_incompatible";
        }
    }
    "normal"
}

fn remove(config: &mut Value, path: &str) -> Option<Value> {
    if let Some((head, tail)) = path.split_once('.') {
        return remove(config.get_mut(head)?, tail);
    }
    config.as_object_mut()?.remove(path)
}

fn rename(config: &mut Value, from: &str, to: &str) {
    if let Some(value) = remove(config, from) {
        config[to] = value;
    }
}

fn rows<'a>(table: &'a mut Value, key: &str) -> &'a mut [Value] {
    table
        .get_mut(key)
        .and_then(Value::as_array_mut)
        .map(Vec::as_mut_slice)
        .unwrap_or_default()
}

pub(super) fn downgrade(table: &mut Value, v: Version) {
    if v < (3, 3, 0) {
        for row in rows(table, "vaults") {
            if row["name"] == "env"
                && let Some(prefix) = row["config"]["prefix"].as_str()
            {
                row["config"]["prefix"] = json!(prefix.replace('-', "_"));
            }
        }
        for entity in [
            "ca_certificates",
            "certificates",
            "consumers",
            "targets",
            "upstreams",
            "plugins",
            "workspaces",
            "snis",
        ] {
            for row in rows(table, entity) {
                remove(row, "updated_at");
            }
        }
    }
    if v < (3, 2, 0) {
        for service in rows(table, "services") {
            if service["protocol"] == "tls" {
                for key in [
                    "client_certificate",
                    "tls_verify",
                    "tls_verify_depth",
                    "ca_certificates",
                ] {
                    remove(service, key);
                }
            }
        }
        for upstream in rows(table, "upstreams") {
            if upstream["algorithm"] == "latency" {
                upstream["algorithm"] = json!("round-robin");
            }
            if v < (3, 1, 0) {
                remove(upstream, "use_srv_name");
            }
        }
    }
    for plugin in rows(table, "plugins") {
        if v < (3, 2, 0) {
            remove(plugin, "instance_name");
        }
        let name = plugin["name"].as_str().unwrap_or_default().to_owned();
        let config = &mut plugin["config"];
        if !config.is_object() {
            continue;
        }
        adapt(&name, config, v);
        for &(since, plugin, fields) in REMOVED {
            if v < since && name == plugin {
                for field in fields.split_ascii_whitespace() {
                    remove(config, field);
                }
            }
        }
    }
}

fn adapt(name: &str, c: &mut Value, v: Version) {
    if v < (3, 9, 0)
        && matches!(
            name,
            "ai-proxy" | "ai-request-transformer" | "ai-response-transformer"
        )
    {
        let proxy = name == "ai-proxy";
        let model = if proxy {
            c.get_mut("model")
        } else {
            c.pointer_mut("/llm/model")
        };
        if let Some(model) = model {
            let provider = model["provider"].as_str().unwrap_or_default();
            if provider == "huggingface"
                || v < (3, 8, 0) && matches!(provider, "bedrock" | "gemini")
            {
                if provider == "huggingface" {
                    remove(model, "options.huggingface");
                }
                model["provider"] = json!("openai");
                if proxy {
                    c["route_type"] = json!("preserve");
                }
            } else if proxy
                && v < (3, 8, 0)
                && provider == "mistral"
                && model["options"]["upstream_url"].is_null()
            {
                model["options"]["upstream_url"] = json!("https://api.mistral.ai:443");
            }
        }
        if proxy && v < (3, 7, 0) && c["route_type"] == "preserve" {
            c["route_type"] = json!("llm/v1/chat");
        }
    }
    if v < (3, 8, 0) {
        match name {
            "aws-lambda" => {
                remove(c, "aws_sts_endpoint_url");
            }
            "opentelemetry" => rename(c, "traces_endpoint", "endpoint"),
            _ => {}
        }
    }
    if v < (3, 6, 0) {
        if matches!(name, "rate-limiting" | "response-ratelimiting")
            && c["policy"] == "redis"
            && let Some(redis) = remove(c, "redis")
        {
            for key in [
                "host",
                "port",
                "username",
                "password",
                "database",
                "timeout",
                "ssl",
                "ssl_verify",
                "server_name",
            ] {
                if let Some(value) = redis.get(key) {
                    c[format!("redis_{key}")] = value.clone();
                }
            }
        } else if name == "acme"
            && c["storage"] == "redis"
            && let Some(r) = c.pointer_mut("/storage_config/redis")
        {
            *r = json!({"host": r["host"], "port": r["port"], "auth": r["password"],
                "database": r["database"], "ssl":r["ssl"], "ssl_verify":r["ssl_verify"],
                "ssl_server_name": r["server_name"], "namespace":r["extra_options"]["namespace"],
                "scan_count":r["extra_options"]["scan_count"]});
        }
    }
    let unsupported_header =
        |value: &Value| v < (3, 5, 0) && value == "gcp" || v < (3, 4, 0) && value == "aws";
    if matches!(name, "zipkin" | "opentelemetry") && unsupported_header(&c["header_type"]) {
        c["header_type"] = json!("preserve");
    }
    if name == "zipkin" && unsupported_header(&c["default_header_type"]) {
        c["default_header_type"] = json!("b3");
    }
    if v < (3, 3, 0) && matches!(name, "statsd" | "datadog" | "opentelemetry") {
        let (size, count, delay, seconds) = if name == "opentelemetry" {
            ("batch_span_count", 200, "batch_flush_delay", 3)
        } else {
            if !c["retry_count"].is_number() {
                c["retry_count"] = json!(10);
            }
            ("queue_size", 1, "flush_timeout", 2)
        };
        for (old, key, fallback) in [
            (size, "max_batch_size", count),
            (delay, "max_coalescing_delay", seconds),
        ] {
            if !c[old].is_number() {
                c[old] = c["queue"]
                    .get(key)
                    .filter(|x| x.is_number())
                    .cloned()
                    .unwrap_or(json!(fallback));
            }
        }
    }
    if v < (3, 2, 0) && name == "session" {
        for (from, to) in [
            ("idling_timeout", "cookie_idletime"),
            ("rolling_timeout", "cookie_lifetime"),
            ("stale_ttl", "cookie_discard"),
            ("cookie_same_site", "cookie_samesite"),
            ("cookie_http_only", "cookie_httponly"),
            ("remember", "cookie_persistent"),
        ] {
            rename(c, from, to);
        }
        if c["cookie_samesite"] == "Default" {
            c["cookie_samesite"] = json!("Lax");
        }
    }
}

// Dotted paths are relative to plugin.config, removed below the listed version.
const REMOVED: &[(Version, &str, &str)] = &[
    (
        (3, 1, 0),
        "acme",
        "enable_ipv4_common_name storage_config.redis.ssl storage_config.redis.ssl_verify storage_config.redis.ssl_server_name",
    ),
    ((3, 1, 0), "rate-limiting", "error_code error_message"),
    (
        (3, 1, 0),
        "response-ratelimiting",
        "redis_ssl redis_ssl_verify redis_server_name",
    ),
    ((3, 1, 0), "datadog", "retry_count queue_size flush_timeout"),
    ((3, 1, 0), "statsd", "retry_count queue_size flush_timeout"),
    ((3, 1, 0), "session", "cookie_persistent"),
    ((3, 1, 0), "zipkin", "http_response_header_for_traceid"),
    ((3, 2, 0), "statsd", "tag_style"),
    (
        (3, 2, 0),
        "session",
        "audience absolute_timeout remember_cookie_name remember_rolling_timeout remember_absolute_timeout response_headers request_headers",
    ),
    ((3, 2, 0), "aws-lambda", "aws_imds_protocol_version"),
    ((3, 2, 0), "zipkin", "phase_duration_flavor"),
    (
        (3, 3, 0),
        "acme",
        "account_key storage_config.redis.namespace",
    ),
    ((3, 3, 0), "aws-lambda", "disable_https"),
    ((3, 3, 0), "proxy-cache", "ignore_uri_case"),
    (
        (3, 3, 0),
        "opentelemetry",
        "http_response_header_for_traceid queue header_type",
    ),
    ((3, 3, 0), "http-log", "queue"),
    ((3, 3, 0), "statsd", "queue"),
    ((3, 3, 0), "datadog", "queue"),
    ((3, 3, 0), "zipkin", "queue"),
    ((3, 4, 0), "rate-limiting", "sync_rate"),
    ((3, 4, 0), "proxy-cache", "response_headers"),
    ((3, 5, 0), "acme", "storage_config.redis.scan_count"),
    ((3, 5, 0), "cors", "private_network"),
    ((3, 5, 0), "session", "read_body_for_logout"),
    ((3, 6, 0), "opentelemetry", "sampling_rate"),
    ((3, 6, 0), "basic-auth", "realm"),
    ((3, 7, 0), "opentelemetry", "propagation"),
    ((3, 7, 0), "zipkin", "propagation"),
    (
        (3, 7, 0),
        "ai-proxy",
        "response_streaming model.options.upstream_path",
    ),
    (
        (3, 7, 0),
        "ai-request-transformer",
        "llm.model.options.upstream_path",
    ),
    (
        (3, 7, 0),
        "ai-response-transformer",
        "llm.model.options.upstream_path",
    ),
    ((3, 7, 0), "key-auth", "realm"),
    ((3, 8, 0), "response-transformer", "rename.json"),
    ((3, 8, 0), "aws-lambda", "empty_arrays_mode"),
    ((3, 8, 0), "ldap-auth", "realm"),
    ((3, 8, 0), "hmac-auth", "realm"),
    ((3, 8, 0), "jwt", "realm"),
    ((3, 8, 0), "oauth2", "realm"),
    (
        (3, 8, 0),
        "opentelemetry",
        "traces_endpoint logs_endpoint queue.concurrency_limit",
    ),
    (
        (3, 8, 0),
        "ai-proxy",
        "max_request_body_size model.options.gemini auth.gcp_use_service_account auth.gcp_service_account_json model.options.bedrock auth.aws_access_key_id auth.aws_secret_access_key auth.allow_override model_name_header",
    ),
    ((3, 8, 0), "ai-prompt-decorator", "max_request_body_size"),
    (
        (3, 8, 0),
        "ai-prompt-guard",
        "match_all_roles max_request_body_size",
    ),
    ((3, 8, 0), "ai-prompt-template", "max_request_body_size"),
    (
        (3, 8, 0),
        "ai-request-transformer",
        "max_request_body_size llm.model.options.gemini llm.auth.gcp_use_service_account llm.auth.gcp_service_account_json llm.model.options.bedrock llm.auth.aws_access_key_id llm.auth.aws_secret_access_key llm.auth.allow_override",
    ),
    (
        (3, 8, 0),
        "ai-response-transformer",
        "max_request_body_size llm.model.options.gemini llm.auth.gcp_use_service_account llm.auth.gcp_service_account_json llm.model.options.bedrock llm.auth.aws_access_key_id llm.auth.aws_secret_access_key llm.auth.allow_override",
    ),
    ((3, 8, 0), "prometheus", "ai_metrics"),
    ((3, 8, 0), "acl", "always_use_authenticated_groups"),
    ((3, 8, 0), "http-log", "queue.concurrency_limit"),
    ((3, 8, 0), "statsd", "queue.concurrency_limit"),
    ((3, 8, 0), "datadog", "queue.concurrency_limit"),
    ((3, 8, 0), "zipkin", "queue.concurrency_limit"),
    ((3, 9, 1), "ai-proxy", "llm_format"),
    ((3, 9, 1), "ai-prompt-guard", "llm_format"),
    ((3, 9, 1), "ai-prompt-decorator", "llm_format"),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_configured_plugins_gate_sync() {
        assert_eq!(accepted("3.9.1000-enterprise-version"), Some((3, 9, 1000)));
        assert_eq!(accepted("3.0.0"), Some((3, 0, 0)));
        for bad in ["2.9.0", "3.10.0", "4.0.0", "3.9", "invalid"] {
            assert_eq!(accepted(bad), None);
        }
        let cp = BTreeMap::from([
            ("key-auth".into(), KONG_VERSION.into()),
            ("opentelemetry".into(), KONG_VERSION.into()),
        ]);
        let configured = HashSet::from(["key-auth".into()]);
        let mut dp = BTreeMap::new();
        assert_eq!(status(&configured, &cp, &dp), "plugin_set_incompatible");
        for bad in ["2.1.0", "3.10.0"] {
            dp.insert("key-auth".into(), version(bad));
            assert_eq!(status(&configured, &cp, &dp), "plugin_version_incompatible");
        }
        for ok in ["", "3.1.0", "3.9.1000"] {
            dp.insert("key-auth".into(), version(ok));
            assert_eq!(status(&configured, &cp, &dp), "normal");
        }
        dp.insert("opentelemetry".into(), version("0.1.0"));
        assert_eq!(status(&cp.keys().cloned().collect(), &cp, &dp), "normal");
    }

    #[test]
    fn downgrades_are_cumulative() {
        let mut table = json!({
            "services":[{"protocol":"tls","tls_verify":true},{"protocol":"https","tls_verify":true}],
            "upstreams":[{"algorithm":"latency","use_srv_name":true}],
            "vaults":[{"name":"env","config":{"prefix":"my-var"}}],
            "plugins":[
                {"name":"session","instance_name":"s","updated_at":42,"config":{"remember":true,"cookie_same_site":"Default","rolling_timeout":10}},
                {"name":"opentelemetry","config":{"traces_endpoint":"endpoint","queue":{"max_batch_size":30}}},
                {"name":"rate-limiting","config":{"sync_rate":0.1,"redis":{"host":"cache"},"policy":"redis"}},
                {"name":"ai-proxy","config":{"model":{"provider":"huggingface","options":{"huggingface":{}}},"llm_format":"foo"}},
                {"name":"zipkin","config":{"header_type":"gcp","default_header_type":"aws"}},
                {"name":"http-log","config":{"queue":{"concurrency_limit":2,"max_batch_size":10}}}
            ]
        });
        downgrade(&mut table, (3, 7, 0));
        assert_eq!(table["plugins"][3]["config"]["route_type"], "preserve");
        assert_eq!(
            table["plugins"][5]["config"]["queue"],
            json!({"max_batch_size":10})
        );
        downgrade(&mut table, (3, 0, 0));
        assert_eq!(table["services"][0], json!({"protocol":"tls"}));
        assert_eq!(table["services"][1]["tls_verify"], true);
        assert_eq!(table["upstreams"][0], json!({"algorithm":"round-robin"}));
        assert_eq!(table["vaults"][0]["config"]["prefix"], "my_var");
        let p = &table["plugins"];
        assert_eq!(
            p[0],
            json!({"name":"session","config":{"cookie_samesite":"Lax","cookie_lifetime":10}})
        );
        assert_eq!(
            p[1]["config"],
            json!({"endpoint":"endpoint","batch_span_count":30,"batch_flush_delay":3})
        );
        assert_eq!(
            p[2]["config"],
            json!({"redis_host":"cache","policy":"redis"})
        );
        assert_eq!(
            p[3]["config"],
            json!({"model":{"provider":"openai","options":{}},"route_type":"llm/v1/chat"})
        );
        assert_eq!(
            p[4]["config"],
            json!({"header_type":"preserve","default_header_type":"b3"})
        );
    }
}
