//! Schema and phase vectors from the Lua traffic plugin specs.
use std::{sync::Arc, time::Duration};

use http::{HeaderMap, HeaderValue, Method, StatusCode};
use kyorux_pdk::{
    Credential, Flow, HttpCtx, LocalBody, LocalResponse, LogContext, MemoryStore, PluginFactory,
    PluginInstance, PluginScope, RequestInfo, ResponseSource, SharedDicts,
};
use serde_json::{Value, json};

use crate::{
    bot_detection::BotDetectionFactory, ip_restriction::IpRestrictionFactory,
    redirect::RedirectFactory, request_size_limiting::RequestSizeLimitingFactory,
    response_ratelimiting::ResponseRateLimitingFactory,
};

fn context() -> HttpCtx {
    HttpCtx::new(
        RequestInfo {
            method: Method::POST,
            scheme: "http".into(),
            host: "example.test".into(),
            path: "/status/200".into(),
            raw_query: Some("keep=this".into()),
            headers: HeaderMap::new(),
            client_ip: "127.0.0.1".parse().unwrap(),
        },
        Arc::new(MemoryStore::new()),
        Arc::new(SharedDicts::new()),
    )
}

fn plugin(factory: impl PluginFactory, config: Value) -> Arc<dyn PluginInstance> {
    factory.build(&config, PluginScope::default()).unwrap()
}

fn error(factory: impl PluginFactory, config: Value, path: &str, message: &str) {
    let errors = factory
        .build(&config, PluginScope::default())
        .err()
        .expect("invalid config");
    assert!(
        errors
            .iter()
            .any(|e| e.path == path && e.message == message),
        "{errors:?}"
    );
}

fn exit(flow: Flow) -> LocalResponse {
    match flow {
        Flow::Exit(response) => response,
        Flow::Continue => panic!("expected local response"),
    }
}

#[tokio::test]
async fn ip_restriction_checks_both_address_families_and_denies_first() {
    let instance = plugin(
        IpRestrictionFactory,
        json!({
            "allow": ["127.0.0.1/8", "2001:db8::8/32"],
            "deny": ["127.0.0.2/32", "::ffff:127.0.0.3/128", "2001:db8:0:1::/64"]
        }),
    );
    let mut ctx = context();
    for ip in ["127.0.0.1", "::ffff:127.0.0.1", "2001:db8::abcd"] {
        ctx.request.client_ip = ip.parse().unwrap();
        assert!(matches!(
            instance.access(&mut ctx).await.unwrap(),
            Flow::Continue
        ));
    }
    for ip in [
        "127.0.0.2",
        "::ffff:127.0.0.2",
        "127.0.0.3",
        "2001:db8:0:1::7",
        "192.0.2.1",
        "::1",
    ] {
        ctx.request.client_ip = ip.parse().unwrap();
        let response = exit(instance.access(&mut ctx).await.unwrap());
        assert_eq!(response.status, 403);
        assert_eq!(
            response.body,
            LocalBody::Error(Some(format!("IP address not allowed: {ip}")))
        );
    }
    error(
        IpRestrictionFactory,
        json!({"allow": [], "deny": []}),
        "config",
        "at least one of these fields must be non-empty: 'config.allow', 'config.deny'",
    );
    error(
        IpRestrictionFactory,
        json!({"allow": [12, "::1/129"]}),
        "config.allow[1]",
        "invalid ip or cidr range: '::1/129'",
    );
    error(
        IpRestrictionFactory,
        json!({"deny": ["127.0.0.1/-1"]}),
        "config.deny[0]",
        "invalid ip or cidr range: '127.0.0.1/-1'",
    );
}

#[tokio::test]
async fn request_size_limiting_matches_units_and_expect_statuses() {
    let mut ctx = context();
    let default = plugin(RequestSizeLimitingFactory, json!({}));
    assert!(matches!(
        default.access(&mut ctx).await.unwrap(),
        Flow::Continue
    ));
    assert!(ctx.buffer_request_body);
    assert!(
        default
            .request_body_filter(&ctx, 128 * 1024 * 1024)
            .is_none()
    );
    assert_eq!(
        default
            .request_body_filter(&ctx, 128 * 1024 * 1024 + 1)
            .unwrap()
            .status,
        413
    );

    let strict = plugin(
        RequestSizeLimitingFactory,
        json!({
            "require_content_length": true, "size_unit": "kilobytes", "allowed_payload_size": 1
        }),
    );
    ctx.buffer_request_body = false;
    assert_eq!(exit(strict.access(&mut ctx).await.unwrap()).status, 411);
    ctx.request
        .headers
        .insert("content-length", HeaderValue::from_static("1024"));
    assert!(matches!(
        strict.access(&mut ctx).await.unwrap(),
        Flow::Continue
    ));
    assert!(!ctx.buffer_request_body);
    ctx.request
        .headers
        .insert("content-length", HeaderValue::from_static("1025"));
    ctx.request
        .headers
        .insert("expect", HeaderValue::from_static("100-Continue"));
    let response = exit(strict.access(&mut ctx).await.unwrap());
    assert_eq!(response.status, 417);
    assert_eq!(
        response.body,
        LocalBody::Error(Some("Request size limit exceeded".into()))
    );

    ctx.request.headers.remove("content-length");
    ctx.request
        .headers
        .insert("transfer-encoding", HeaderValue::from_static("chunked"));
    assert!(matches!(
        strict.access(&mut ctx).await.unwrap(),
        Flow::Continue
    ));
    assert!(ctx.buffer_request_body);
    assert!(strict.request_body_filter(&ctx, 1024).is_none());
    assert_eq!(strict.request_body_filter(&ctx, 1025).unwrap().status, 417);
}

#[tokio::test]
async fn redirect_accepts_non_redirect_status_and_rewrites_only_path_and_query() {
    let mut ctx = context();
    let redirect = plugin(
        RedirectFactory,
        json!({
            "status_code": 404, "location": "https://EXAMPLE.com:443/some_path?foo=bar#anchor",
            "keep_incoming_path": true
        }),
    );
    let response = exit(redirect.access(&mut ctx).await.unwrap());
    assert_eq!(response.status, 404);
    assert_eq!(
        response.headers["location"],
        "https://example.com/status/200?keep=this#anchor"
    );
    assert_eq!(response.body, LocalBody::Bytes("redirecting".into()));

    let fixed = plugin(
        RedirectFactory,
        json!({"location": "https://example.com/path?foo=bar"}),
    );
    let response = exit(fixed.access(&mut ctx).await.unwrap());
    assert_eq!(response.status, 301);
    assert_eq!(
        response.headers["location"],
        "https://example.com/path?foo=bar"
    );

    for (status, message) in [
        (json!("abcd"), "expected an integer"),
        (Value::Null, "required field missing"),
        (json!(99), "value should be between 100 and 599"),
        (json!(600), "value should be between 100 and 599"),
    ] {
        error(
            RedirectFactory,
            json!({"location": "https://example.com", "status_code": status}),
            "config.status_code",
            message,
        );
    }
    error(
        RedirectFactory,
        json!({}),
        "config.location",
        "required field missing",
    );
    error(
        RedirectFactory,
        json!({"location": "definitely_not_a_url"}),
        "config.location",
        "missing host in url",
    );
}

#[tokio::test]
async fn bot_detection_uses_allow_then_deny_then_builtins() {
    let mut ctx = context();
    let instance = plugin(
        BotDetectionFactory,
        json!({
            "allow": ["facebookexternalhit/1.1"], "deny": ["facebookexternalhit", "HelloWorld"]
        }),
    );
    assert!(matches!(
        instance.access(&mut ctx).await.unwrap(),
        Flow::Continue
    ));
    for agent in ["facebookexternalhit/1.1", "curl/7.43.0"] {
        ctx.request
            .headers
            .insert("user-agent", HeaderValue::from_static(agent));
        assert!(matches!(
            instance.access(&mut ctx).await.unwrap(),
            Flow::Continue
        ));
    }
    for agent in [
        "HelloWorld",
        "Googlebot/2.1 (+http://www.google.com/bot.html)",
    ] {
        ctx.request
            .headers
            .insert("user-agent", HeaderValue::from_static(agent));
        assert_eq!(exit(instance.access(&mut ctx).await.unwrap()).status, 403);
    }
    ctx.request
        .headers
        .append("user-agent", HeaderValue::from_static("curl/7.43.0"));
    let response = exit(instance.access(&mut ctx).await.unwrap());
    assert_eq!(response.status, 400);
    assert_eq!(
        response.body,
        LocalBody::Error(Some("Only one User-Agent header allowed".into()))
    );
}

#[test]
fn response_ratelimiting_validates_periods_and_redis() {
    let factory = ResponseRateLimitingFactory::default;
    plugin(
        factory(),
        json!({"limits": {"video": {"second": null, "minute": 1}}}),
    );
    plugin(
        factory(),
        json!({"limits": {"video": {"second": 1}}, "policy": "redis", "redis_host": "localhost"}),
    );
    error(
        factory(),
        json!({"limits": {}}),
        "config.limits",
        "length must be at least 1",
    );
    error(
        factory(),
        json!({"limits": {"video": {"seco": 1}}}),
        "config.limits.video.seco",
        "unknown field",
    );
    error(
        factory(),
        json!({"limits": {"video": {"month": 6, "year": 5}}}),
        "config.limits",
        "the limit for year(5.0) cannot be lower than the limit for month(6.0)",
    );
    error(
        factory(),
        json!({"limits": {"video": {"second": 1}}, "policy": "redis"}),
        "config.redis.host",
        "required field missing",
    );
}

#[tokio::test]
async fn response_ratelimiting_keeps_fractional_usage_and_first_cost_header() {
    let mut ctx = context();
    let instance = plugin(
        ResponseRateLimitingFactory::default(),
        json!({
            "limits": {"video": {"day": 1.5, "year": 4}, "image": {"day": 2}}
        }),
    );
    let log = LogContext {
        status: Some(StatusCode::OK),
        source: ResponseSource::Service,
        route: None,
        service: None,
        ingress_bytes: 0,
        egress_bytes: 0,
        request_time: Duration::ZERO,
        gateway_time: Duration::ZERO,
        upstream_time: None,
    };
    ctx.client.authenticate(
        None,
        Some(Credential {
            id: "credit-id".into(),
            consumer_id: None,
        }),
    );
    instance.access(&mut ctx).await.unwrap();
    ctx.response.headers.append(
        "x-kong-limit",
        HeaderValue::from_static("unknown=5, video=0.5"),
    );
    ctx.response
        .headers
        .append("x-kong-limit", HeaderValue::from_static("image=1"));
    ctx.service_response_headers
        .clone_from(&ctx.response.headers);
    // A downstream edit must not change the cost reported by the Service.
    ctx.response
        .headers
        .insert("x-kong-limit", HeaderValue::from_static("video=50"));
    instance.header_filter(&mut ctx).unwrap();
    assert_eq!(ctx.response.headers["x-ratelimit-remaining-video-day"], "1");
    assert_eq!(ctx.response.headers["x-ratelimit-remaining-image-day"], "2");
    assert!(!ctx.response.headers.contains_key("x-kong-limit"));
    instance.log(&ctx, &log);

    instance.access(&mut ctx).await.unwrap();
    assert_eq!(ctx.upstream.headers["x-ratelimit-remaining-video"], "1");
    ctx.service_response_headers
        .insert("x-kong-limit", HeaderValue::from_static("video=2"));
    instance.header_filter(&mut ctx).unwrap();
    assert!(!ctx.suppress_response_body);
    instance.log(&ctx, &log);

    instance.access(&mut ctx).await.unwrap();
    assert_eq!(ctx.upstream.headers["x-ratelimit-remaining-video"], "-1");
    ctx.service_response_headers
        .insert("x-kong-limit", HeaderValue::from_static("video=1, image=1"));
    instance.header_filter(&mut ctx).unwrap();
    assert_eq!(ctx.response.status, Some(StatusCode::TOO_MANY_REQUESTS));
    assert!(ctx.suppress_response_body);
    instance.log(&ctx, &log);

    instance.access(&mut ctx).await.unwrap();
    assert_eq!(ctx.upstream.headers["x-ratelimit-remaining-video"], "-1");
    assert_eq!(ctx.upstream.headers["x-ratelimit-remaining-image"], "2");
}
