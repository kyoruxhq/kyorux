// Only explicitly supplied, unapplied properties reach this table. Keep the
// default conservative, especially for arbitrary nginx directive injection.
const PROPERTIES: &[(&str, Option<&str>)] = &[
    (
        "nginx_user nginx_main_user nginx_main_worker_rlimit_nofile nginx_events_worker_connections nginx_events_multi_accept nginx_daemon nginx_main_daemon",
        None,
    ),
    (
        "lua_socket_pool_size lua_socket_log_errors lua_code_cache lua_package_cpath lua_package_path lua_ssl_session_reuse lua_shared_dict lua_max_running_timers lua_max_pending_timers nginx_http_lua_regex_cache_max_entries nginx_http_lua_regex_match_limit",
        None,
    ),
    (
        "ssl_session_timeout ssl_session_tickets ssl_session_cache_size nginx_http_ssl_session_timeout nginx_stream_ssl_session_timeout nginx_http_ssl_session_tickets nginx_stream_ssl_session_tickets",
        None,
    ),
    (
        "worker_consistency router_consistency dedicated_config_processing privileged_worker worker_events_max_payload",
        None,
    ),
    (
        "request_debug request_debug_token",
        Some("request timing diagnostics and token authentication are unavailable"),
    ),
    (
        "nginx_stream_lua_ssl_protocols",
        Some("outbound TLS protocol restrictions are not applied"),
    ),
    (
        "upstream_keepalive_max_requests",
        Some("upstream connection request count is not limited"),
    ),
    (
        "client_body_buffer_size nginx_http_client_body_buffer_size",
        Some("proxy body spill threshold stays at 8 KiB"),
    ),
    (
        "admin_gui_listen admin_gui_url admin_gui_path admin_gui_ssl_cert admin_gui_ssl_cert_key",
        Some("Admin GUI settings are not applied"),
    ),
    (
        "db_cache_ttl db_cache_neg_ttl db_resurrect_ttl db_cache_warmup_entities",
        Some("native cache policy is used"),
    ),
    (
        "nginx_http_charset",
        Some("response character set is not changed"),
    ),
    (
        "proxy_server cluster_use_proxy",
        Some("forward proxies apply only to hybrid data planes with cluster_use_proxy enabled"),
    ),
    (
        "proxy_server_ssl_verify",
        Some("proxy TLS verification applies only to HTTPS proxies used for hybrid clustering"),
    ),
    (
        "nginx_proxy_real_ip_header real_ip_header",
        Some(
            "check the header name and enable proxy_protocol on the proxy listener when using PROXY addresses",
        ),
    ),
    (
        "*keepalive_requests",
        Some("connection request count is not limited by this directive"),
    ),
    (
        "*limit_req *limit_req_zone *limit_req_status *limit_req_dry_run",
        Some("nginx request rate limiting is not applied"),
    ),
    (
        "*limit_conn *limit_conn_zone *limit_conn_status *limit_conn_dry_run",
        Some("nginx connection limiting is not applied"),
    ),
    (
        "*allow *deny *satisfy",
        Some("nginx access rules are not enforced"),
    ),
    (
        "*proxy_ssl_verify *proxy_ssl_verify_depth *proxy_ssl_trusted_certificate *proxy_ssl_name *proxy_ssl_server_name *proxy_ssl_certificate *proxy_ssl_certificate_key *proxy_ssl_session_reuse *grpc_ssl_verify *grpc_ssl_trusted_certificate *grpc_ssl_verify_depth",
        Some("upstream TLS policy is not applied"),
    ),
    (
        "nginx_proxy_ssl_session_tickets nginx_proxy_ssl_session_cache nginx_proxy_ssl_session_timeout nginx_admin_ssl_session_tickets nginx_admin_ssl_session_cache nginx_admin_ssl_session_timeout nginx_status_ssl_session_tickets nginx_status_ssl_session_cache nginx_status_ssl_session_timeout nginx_sproxy_ssl_session_tickets nginx_sproxy_ssl_session_cache nginx_sproxy_ssl_session_timeout",
        None,
    ),
    (
        "*ssl_verify_client *ssl_client_certificate *ssl_trusted_certificate *ssl_verify_depth *ssl_crl",
        Some("downstream client certificate policy is not applied"),
    ),
    (
        "*ssl_conf_command *ssl_ecdh_curve *ssl_reject_handshake",
        Some("downstream TLS directive is not applied"),
    ),
    (
        "client_max_body_size nginx_client_max_body_size",
        Some("has no effect, use nginx_http_client_max_body_size"),
    ),
    (
        "*client_max_body_size",
        Some("body limit in this nginx context is not applied"),
    ),
];

fn effect(key: &str) -> Option<&'static str> {
    for &(names, effect) in PROPERTIES {
        if names.split_whitespace().any(|name| {
            name == key
                || key.starts_with("nginx_")
                    && name
                        .strip_prefix('*')
                        .is_some_and(|suffix| key.ends_with(suffix))
        }) {
            return effect;
        }
    }
    Some(if key.starts_with("nginx_") {
        "nginx directive is not applied"
    } else {
        "setting is not applied by the native gateway"
    })
}

pub(crate) fn messages(keys: &[String]) -> Vec<String> {
    let mut info = Vec::new();
    let mut messages = Vec::new();
    for key in keys {
        if let Some(reason) = effect(key) {
            messages.push(format!("Warning: {key}: {reason}"));
        } else {
            info.push(key.as_str());
        }
    }
    if !info.is_empty() {
        messages.insert(
            0,
            format!(
                "Info: nginx and Lua settings without a native equivalent: {}",
                info.join(", ")
            ),
        );
    }
    messages
}
