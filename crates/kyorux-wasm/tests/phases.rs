mod support;

use std::sync::Arc;

use http::HeaderValue;
use kyorux_pdk::{
    Flow, HttpCtx, MemoryStore, PluginFactory, PluginInstance, PluginScope, RequestInfo,
};
use kyorux_wasm::{Limits, Module, WasmFactory};
use serde_json::json;
use support::{component, guests};

fn factory(core: &[u8]) -> WasmFactory {
    let limits = Limits {
        instances: 1,
        ..Limits::default()
    };
    WasmFactory::new(
        Arc::new(Module::load(&component(core), &limits).unwrap()),
        limits,
    )
}

fn context(path: &str) -> HttpCtx {
    HttpCtx::new(
        RequestInfo {
            method: http::Method::GET,
            scheme: "http".into(),
            host: "local".into(),
            path: path.into(),
            raw_query: None,
            headers: Default::default(),
            client_ip: "127.0.0.1".parse().unwrap(),
        },
        Arc::new(MemoryStore::new()),
        Arc::default(),
    )
}

fn fixture() -> Arc<dyn PluginInstance> {
    factory(&guests().phases)
        .build(&json!({}), PluginScope::default())
        .unwrap()
}

#[tokio::test]
async fn request_data_is_not_visible_to_next_request() {
    let packed = "x".repeat(80);
    let plugin = factory(&guests().header_auth)
        .build(&json!({"keys":["good", packed]}), PluginScope::default())
        .unwrap();
    assert!(!plugin.needs_request_body());
    for key in ["good", packed.as_str()] {
        let mut first = context("/");
        first
            .request
            .headers
            .insert("apikey", HeaderValue::from_str(key).unwrap());
        first.upstream.headers.clone_from(&first.request.headers);
        first
            .upstream
            .header_name_overrides
            .insert(http::HeaderName::from_static("apikey"), "ApiKey".into());
        assert!(matches!(
            plugin.access(&mut first).await.unwrap(),
            Flow::Continue
        ));
        assert_eq!(first.request.headers["apikey"], key);
        assert!(!first.upstream.headers.contains_key("apikey"));
        assert!(first.upstream.header_name_overrides.is_empty());

        let mut next = context("/");
        let Flow::Exit(response) = plugin.access(&mut next).await.unwrap() else {
            panic!("request without a credential was allowed");
        };
        assert_eq!(response.status, 401);
    }
}

#[tokio::test]
async fn config_defaults_come_from_schema() {
    let mut ctx = context("/default");
    assert!(matches!(
        fixture().access(&mut ctx).await.unwrap(),
        Flow::Continue
    ));
    assert_eq!(ctx.upstream.headers["x-checked"], "default-value");
}

#[test]
fn config_type_errors_and_unknown_fields() {
    let config = json!({"unknown": true, "key": 12});
    let Err(errors) = factory(&guests().phases).build(&config, PluginScope::default()) else {
        panic!("invalid configuration was accepted");
    };
    assert!(
        errors
            .iter()
            .any(|e| e.path == "config.unknown" && e.message == "unknown field")
    );
    assert!(
        errors
            .iter()
            .any(|e| e.path == "config.key" && e.message == "expected a string")
    );
}

#[tokio::test]
async fn invalid_changes_are_atomic_and_restore_fields() {
    let plugin = fixture();
    for path in [
        "/bad-header",
        "/bad-value",
        "/too-much-text",
        "/too-much-body",
        "/bad-mask",
        "/bad-framing",
        "/guest-error",
        "/too-many",
    ] {
        let mut ctx = context(path);
        assert!(plugin.access(&mut ctx).await.is_err(), "{path}");
        assert_eq!(ctx.request.path, path);
        assert!(ctx.upstream.headers.is_empty(), "{path}");
        assert!(ctx.response.headers.is_empty(), "{path}");
    }
}

#[tokio::test]
async fn inconsistent_access_words_and_outcomes_fail_closed() {
    for (path, reason) in [
        ("/bad-word", "undefined static rule"),
        ("/outcome-missing", "announced outcome"),
        ("/outcome-other-id", "announced outcome"),
        ("/outcome-left-over", "announced outcome"),
        ("/outcome-repeated", "earlier outcome ID"),
        ("/outcome-empty", "nothing to add"),
    ] {
        let plugin = fixture();
        for path in ["/default", path, "/default"] {
            let mut ctx = context(path);
            let result = plugin.access(&mut ctx).await;
            assert_eq!(ctx.request.path, path);
            if path == "/default" {
                assert!(matches!(result.unwrap(), Flow::Continue));
                assert_eq!(ctx.upstream.headers["x-checked"], "default-value");
            } else {
                let error = result.unwrap_err().to_string();
                assert!(error.contains(reason), "{path}: {error}");
                assert!(ctx.upstream.headers.is_empty(), "{path}");
                assert!(ctx.response.headers.is_empty(), "{path}");
            }
        }
    }
}

#[tokio::test]
async fn gateway_managed_headers_are_rejected_case_insensitively() {
    let plugin = fixture();
    for header in [
        "Connection",
        "Transfer-Encoding",
        "Content-Length",
        "Upgrade",
        "Keep-Alive",
        "Proxy-Connection",
        "TE",
        "Trailer",
        "Content_Length",
        "Host",
        "Expect",
    ] {
        let mut ctx = context(&format!("/framing/{header}"));
        let error = plugin.access(&mut ctx).await.unwrap_err();
        assert!(
            error.to_string().contains(&header.to_ascii_lowercase()),
            "{error}"
        );
        assert!(ctx.upstream.headers.is_empty());
    }
}

#[tokio::test]
async fn log_timeout_retires_the_store() {
    use std::time::Duration;
    let plugin = fixture();
    let mut ctx = context("/log-loop");
    let log = kyorux_pdk::LogContext {
        status: Some(http::StatusCode::OK),
        source: kyorux_pdk::ResponseSource::Gateway,
        route: None,
        service: None,
        ingress_bytes: 0,
        egress_bytes: 0,
        request_time: Duration::ZERO,
        gateway_time: Duration::ZERO,
        upstream_time: None,
    };
    let task = plugin.log_task(&mut ctx, &log).unwrap();
    tokio::time::timeout(Duration::from_secs(2), tokio::task::spawn_blocking(task))
        .await
        .unwrap()
        .unwrap();

    let mut ctx = context("/default");
    assert!(matches!(
        plugin.access(&mut ctx).await.unwrap(),
        Flow::Continue
    ));
}

#[tokio::test]
async fn upstream_mutations_remove_aliases() {
    let plugin = fixture();
    for (path, expected) in [
        ("/set-aliases", vec!["guest"]),
        ("/add-aliases", vec!["first", "second", "guest"]),
        ("/clear-aliases", vec![]),
    ] {
        let mut ctx = context(path);
        for (name, value) in [
            ("X-Identity", "first"),
            ("x-identity", "second"),
            ("X_Identity", "alias"),
            ("x_identity", "other alias"),
        ] {
            ctx.upstream.headers.append(
                http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_static(value),
            );
        }
        plugin.access(&mut ctx).await.unwrap();
        assert!(!ctx.upstream.headers.contains_key("x_identity"), "{path}");
        let values: Vec<_> = ctx.upstream.headers.get_all("x-identity").iter().collect();
        assert_eq!(values, expected, "{path}");
    }
}

#[tokio::test]
async fn guest_diagnostics_are_bounded_and_escape_controls() {
    let mut ctx = context("/guest-diagnostic");
    let phase = fixture().access(&mut ctx).await.unwrap_err().to_string();
    let Err(errors) = factory(&guests().phases).build(
        &json!({"key": "invalid-diagnostic"}),
        PluginScope::default(),
    ) else {
        panic!("configure should reject the input");
    };
    for text in [&phase, &errors[0].message] {
        assert!(text.contains(r"start\n\t\u{85}"), "{text:?}");
        assert!(!text.chars().any(char::is_control), "{text:?}");
        assert!(!text.contains("tail"));
        assert!(text[text.find("start").unwrap()..].len() <= 1024);
    }
}

#[test]
fn header_filter_skips_interim_responses_except_switching_protocols() {
    let plugin = fixture();
    let mut ctx = context("/informational");
    ctx.response.status = Some(http::StatusCode::EARLY_HINTS);
    plugin.header_filter(&mut ctx).unwrap();
    assert!(ctx.response.headers.is_empty());

    ctx.response.status = Some(http::StatusCode::SWITCHING_PROTOCOLS);
    plugin.header_filter(&mut ctx).unwrap();
    assert_eq!(ctx.response.headers["x-wasm-status"], "101");
}

#[test]
fn configure_uses_a_generic_message_if_the_replacement_contains_a_secret() {
    let Err(errors) = factory(&guests().phases).build(
        &json!({"key": "redacted", "encrypted": "encrypted-value", "reject": true}),
        PluginScope::default(),
    ) else {
        panic!("configure should reject the input");
    };
    assert_eq!(errors[0].path, "config.key");
    assert_eq!(errors[0].message, "plugin rejected its configuration");
}

#[tokio::test]
async fn both_path_reads_match_the_router() {
    let plugin = fixture();
    for raw in ["/%61dmin", "/a/../admin", "//admin", "/a%2fb", "/caf%C3%A9"] {
        let mut ctx = context(raw);
        plugin.access(&mut ctx).await.unwrap();
        assert_eq!(ctx.upstream.headers["x-raw"], raw);
        assert_eq!(
            ctx.upstream.headers["x-normal"].as_bytes(),
            match raw {
                "/a%2fb" => "/a%2Fb",
                "/caf%C3%A9" => "/café",
                _ => "/admin",
            }
            .as_bytes()
        );
    }
}

#[tokio::test]
async fn state_is_per_configuration_and_request() {
    let first = fixture();
    let second = fixture();
    let mut ctx = context("/state");
    first.access(&mut ctx).await.unwrap();
    assert_eq!(ctx.upstream.headers["x-state"], "empty");
    second.access(&mut ctx).await.unwrap();
    for plugin in [&first, &second] {
        plugin.header_filter(&mut ctx).unwrap();
        plugin.body_filter(&mut ctx, b"a", false).unwrap();
        plugin.body_filter(&mut ctx, b"b", true).unwrap();
        plugin.access(&mut context("/state")).await.unwrap();
    }
}

#[tokio::test]
async fn phase_errors_hide_config_secrets_before_they_reach_the_gateway_log() {
    let secret = "secret with a space";
    let plugin = factory(&guests().phases)
        .build(&json!({"key": secret}), PluginScope::default())
        .unwrap();
    let mut ctx = context("/secret-error");
    let errors = [
        plugin.access(&mut ctx).await.unwrap_err(),
        plugin.header_filter(&mut ctx).unwrap_err(),
        plugin.body_filter(&mut ctx, b"", true).unwrap_err(),
    ];
    for error in errors {
        let error = error.to_string();
        assert!(
            error.contains("rejected [redacted]") && !error.contains(secret),
            "{error}"
        );
    }

    ctx.request.path = "/large-secret-error".into();
    let error = plugin.access(&mut ctx).await.unwrap_err().to_string();
    assert!(
        error.contains("[redacted] (message exceeds the redaction size limit)"),
        "{error}"
    );
    assert!(!error.contains(secret), "{error}");

    ctx.request.path = "/secret-header-name".into();
    let error = plugin.access(&mut ctx).await.unwrap_err().to_string();
    assert!(
        error.contains("invalid header name") && !error.contains(secret),
        "{error}"
    );
}

#[tokio::test]
async fn wasm_writes_opaque_header_values() {
    let plugin = fixture();
    let mut ctx = context("/opaque-write");
    assert!(matches!(
        plugin.access(&mut ctx).await.unwrap(),
        Flow::Continue
    ));
    let values: Vec<_> = ctx
        .upstream
        .headers
        .get_all("x-opaque")
        .iter()
        .map(HeaderValue::as_bytes)
        .collect();
    assert_eq!(values, [&[0xff][..], &[0xfe][..]]);
    assert_eq!(ctx.response.headers["x-opaque"].as_bytes(), &[0xfd]);

    let Flow::Exit(response) = plugin.access(&mut context("/opaque-exit")).await.unwrap() else {
        panic!("expected a local response");
    };
    assert_eq!(response.headers["x-opaque"].as_bytes(), &[0xfc]);
}
