//! Cases from kyorux-gateway `spec/03-plugins/14-request-termination/`
//! at `cda855a6c`, with additional coverage for trigger presence and schema bounds.

use http::{HeaderMap, HeaderValue, Method, header::CONTENT_TYPE};
use kyorux_pdk::{DefaultsProfile, MemoryStore, RequestInfo, SharedDicts, errors};
use serde_json::json;

use super::*;

fn ctx() -> HttpCtx {
    let request = RequestInfo {
        method: Method::GET,
        scheme: "http".into(),
        host: "example.test".into(),
        path: "/status/200".into(),
        raw_query: None,
        headers: HeaderMap::new(),
        client_ip: "127.0.0.1".parse().unwrap(),
    };
    HttpCtx::new(
        request,
        Arc::new(MemoryStore::new()),
        Arc::new(SharedDicts::new()),
    )
}

fn plugin(config: Value) -> Arc<dyn PluginInstance> {
    RequestTerminationFactory
        .build(&config, PluginScope::default())
        .unwrap()
}

async fn exit(config: Value) -> LocalResponse {
    let Flow::Exit(response) = plugin(config).access(&mut ctx()).await.unwrap() else {
        panic!("expected a local response");
    };
    response
}

#[tokio::test]
async fn registry_and_smoke_configuration() {
    for profile in [DefaultsProfile::Kyorux, DefaultsProfile::Kong] {
        let registry = crate::registry(profile);
        let factory = registry
            .iter()
            .find(|f| f.name() == "request-termination")
            .unwrap();
        assert_eq!(factory.priority(), 2);
        assert_eq!(factory.version(), crate::KONG_VERSION);
        let instance = factory
            .build(
                &json!({"status_code": 200, "message": "ok"}),
                PluginScope::default(),
            )
            .unwrap();
        let Flow::Exit(response) = instance.access(&mut ctx()).await.unwrap() else {
            panic!("expected the smoke response");
        };
        let (status, _, body) = response.render([], "request-id");
        assert_eq!(status, 200);
        assert_eq!(body, r#"{"message":"ok"}"#);
    }
}

#[test]
fn schema_accepts_supported_combinations() {
    for config in [
        Value::Null,
        json!({}),
        json!({"status_code": 100}),
        json!({"status_code": 404.0}),
        json!({"status_code": 599}),
        json!({"message": "Not found"}),
        json!({"body": "<h1>Not found</h1>"}),
        json!({"body": "<h1>Not found</h1>", "content_type": "text/html"}),
        json!({"trigger": "header_name", "echo": false}),
        json!({"trigger": "header_name", "echo": true}),
        json!({"trigger": null, "message": null, "body": null, "content_type": null}),
    ] {
        assert!(
            RequestTerminationFactory
                .build(&config, PluginScope::default())
                .is_ok(),
            "{config}"
        );
    }
}

#[test]
fn schema_reports_kong_errors() {
    for (config, path, message) in [
        (
            json!({"status_code": "404"}),
            "config.status_code",
            "expected an integer",
        ),
        (
            json!({"status_code": 404.5}),
            "config.status_code",
            "expected an integer",
        ),
        (
            json!({"status_code": null}),
            "config.status_code",
            "required field missing",
        ),
        (
            json!({"status_code": 99}),
            "config.status_code",
            "value should be between 100 and 599",
        ),
        (
            json!({"status_code": 600}),
            "config.status_code",
            "value should be between 100 and 599",
        ),
        (
            json!({"message": "error", "body": "test"}),
            "config",
            "message cannot be used with content_type or body",
        ),
        (
            json!({"message": "error", "body": "test", "content_type": "text/html"}),
            "config",
            "message cannot be used with content_type or body",
        ),
        (
            json!({"message": "error", "content_type": "text/html"}),
            "config",
            "message cannot be used with content_type or body",
        ),
        (
            json!({"content_type": "text/html"}),
            "config",
            "content_type requires a body",
        ),
        (
            json!({"echo": true, "body": "test", "content_type": "text/html"}),
            "config",
            "echo cannot be used with content_type and body",
        ),
        (
            json!({"echo": null}),
            "config.echo",
            "required field missing",
        ),
        (json!({"echo": "true"}), "config.echo", "expected a boolean"),
        (
            json!({"trigger": "bad name"}),
            "config.trigger",
            "bad header name 'bad name', allowed characters are A-Z, a-z, 0-9, '_', and '-'",
        ),
        (
            json!({"trigger": 42}),
            "config.trigger",
            "expected a string",
        ),
        (
            json!({"message": ""}),
            "config.message",
            "length must be at least 1",
        ),
        (
            json!({"body": ""}),
            "config.body",
            "length must be at least 1",
        ),
        (
            json!({"content_type": ""}),
            "config.content_type",
            "length must be at least 1",
        ),
        (
            json!({"trigger": ""}),
            "config.trigger",
            "length must be at least 1",
        ),
        (
            json!({"body": "test", "content_type": "text/plain\r\nOther: value"}),
            "config.content_type",
            "invalid characters for a header value",
        ),
        (json!({"extra": true}), "config.extra", "unknown field"),
    ] {
        let Err(errors) = RequestTerminationFactory.build(&config, PluginScope::default()) else {
            panic!("expected a config error for {config}");
        };
        assert_eq!(errors, [ConfigError::new(path, message)], "{config}");
    }
}

#[tokio::test]
async fn access_returns_json_messages_without_negotiation() {
    for (config, expected_status, expected_message) in [
        (json!({}), 503, "Service unavailable"),
        (json!({"status_code": 401}), 401, "Unauthorized"),
        (json!({"status_code": 404}), 404, "Not found"),
        (json!({"status_code": 405}), 405, "Method not allowed"),
        (
            json!({"status_code": 500}),
            500,
            "An unexpected error occurred",
        ),
        (json!({"status_code": 502}), 502, "Bad Gateway"),
        (
            json!({"status_code": 406, "message": "Invalid"}),
            406,
            "Invalid",
        ),
        (
            json!({"status_code": 503, "message": "Maintenance"}),
            503,
            "Maintenance",
        ),
    ] {
        let (status, headers, body) = exit(config).await.render(["text/plain"], "request-id");
        assert_eq!(status, expected_status);
        assert_eq!(headers[CONTENT_TYPE], errors::JSON);
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            json!({"message": expected_message})
        );
    }
}

#[tokio::test]
async fn access_preserves_the_raw_body_and_explicit_content_type() {
    for (config, expected_status, expected_type, expected_body) in [
        (
            json!({"body": "<h1>Service is down for maintenance</h1>"}),
            503,
            None,
            "<h1>Service is down for maintenance</h1>",
        ),
        (
            json!({"status_code": 451, "content_type": "text/html", "body": "<h1>Unavailable</h1>"}),
            451,
            Some("text/html"),
            "<h1>Unavailable</h1>",
        ),
        (
            json!({"body": r#"{"code": 1, "message": "Service unavailable"}"#}),
            503,
            None,
            r#"{"code": 1, "message": "Service unavailable"}"#,
        ),
    ] {
        let (status, headers, body) = exit(config).await.render([], "request-id");
        assert_eq!(status, expected_status);
        assert_eq!(
            headers.get(CONTENT_TYPE).map(|h| h.to_str().unwrap()),
            expected_type
        );
        assert_eq!(body, expected_body);
    }
}

#[tokio::test]
async fn access_has_no_plugin_body_without_a_configured_or_default_message() {
    for code in [200, 204, 418] {
        let (status, headers, body) = exit(json!({"status_code": code}))
            .await
            .render([], "request-id");
        assert_eq!(status, code);
        assert!(!headers.contains_key(CONTENT_TYPE));
        assert!(body.is_empty());
    }
}

#[tokio::test]
async fn trigger_uses_header_or_query_presence() {
    let instance = plugin(json!({"trigger": "X_Stop", "status_code": 404}));
    let mut ctx = ctx();
    for (query, expected) in [
        ("other=yes", false),
        ("x_stop=yes", false),
        ("X_Stop", true),
        ("%58_Stop=", true),
    ] {
        ctx.upstream.raw_query = Some(query.into());
        assert_eq!(
            matches!(instance.access(&mut ctx).await.unwrap(), Flow::Exit(_)),
            expected,
            "{query}"
        );
    }
    ctx.upstream.raw_query = None;
    ctx.upstream
        .headers
        .append("x-stop", HeaderValue::from_static(""));
    ctx.upstream
        .headers
        .append("x-stop", HeaderValue::from_static("another value"));
    let Flow::Exit(response) = instance.access(&mut ctx).await.unwrap() else {
        panic!("expected a local response from the header trigger");
    };
    assert_eq!(response.status, 404);
    ctx.upstream.clear_header("x-stop");
    assert!(matches!(
        instance.access(&mut ctx).await.unwrap(),
        Flow::Continue
    ));
}

#[tokio::test]
async fn echo_reads_the_body_only_when_triggered() {
    let plugin = plugin(json!({"echo": true, "trigger": "debug", "status_code": 404}));
    let mut ctx = ctx();
    assert!(!plugin.needs_request_body_for(&ctx));
    assert!(matches!(
        plugin.access(&mut ctx).await.unwrap(),
        Flow::Continue
    ));
    ctx.upstream.raw_query = Some("debug=1&debug=2".into());
    ctx.upstream
        .headers
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    ctx.upstream.load_body(r#"{"hello":"there"}"#.into());
    ctx.uri_captures.insert("1".into(), "status".into());
    ctx.uri_captures.insert("path".into(), "status".into());
    assert!(plugin.needs_request_body_for(&ctx));
    let Flow::Exit(response) = plugin.access(&mut ctx).await.unwrap() else {
        panic!("expected echo response");
    };
    let (status, _, body) = response.render([], "request-id");
    let payload: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(status, 404);
    assert_eq!(payload["message"], "Not found");
    assert_eq!(payload["request"]["query"], json!({"debug": ["1", "2"]}));
    assert_eq!(payload["request"]["body"], json!({"hello": "there"}));
    assert_eq!(payload["request"]["raw_body"], r#"{"hello":"there"}"#);
    assert_eq!(
        payload["request"]["uri_captures"],
        json!({"named":{"path":"status"}, "unnamed":["status"]})
    );
}
