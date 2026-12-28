use std::sync::atomic::{AtomicU64, Ordering};
use std::time::UNIX_EPOCH;

use http::{HeaderMap, Method};
use kyorux_pdk::{
    Consumer, Credential, DefaultsProfile, MemoryStore, RequestInfo, RouteRef, SharedDicts,
};
use serde_json::json;
use time::Date;

use super::*;
use crate::key_auth::KeyAuthFactory;

mod cluster;
mod redis_integration;

// 2024-01-01 00:00:58 UTC.
const NOW: u64 = 1_704_067_258;

fn factory() -> RateLimitingFactory {
    RateLimitingFactory::with_clock(|| UNIX_EPOCH + Duration::from_secs(NOW))
}

fn build(config: Value, scope: PluginScope) -> Arc<dyn PluginInstance> {
    factory().build(&config, scope).ok().unwrap()
}

fn request(dicts: &Arc<SharedDicts>) -> HttpCtx {
    HttpCtx::new(
        RequestInfo {
            method: Method::GET,
            scheme: "http".into(),
            host: "example.com".into(),
            path: "/test".into(),
            raw_query: None,
            headers: HeaderMap::new(),
            client_ip: "127.0.0.1".parse().unwrap(),
        },
        Arc::new(MemoryStore::new()),
        dicts.clone(),
    )
}

async fn status(plugin: &dyn PluginInstance, ctx: &mut HttpCtx) -> StatusCode {
    match plugin.access(ctx).await.unwrap() {
        Flow::Continue => StatusCode::OK,
        Flow::Exit(response) => response.status,
    }
}

#[test]
fn registry_metadata_matches_kong() {
    for profile in [DefaultsProfile::Kyorux, DefaultsProfile::Kong] {
        let plugin = crate::registry(profile)
            .into_iter()
            .find(|plugin| plugin.name() == "rate-limiting")
            .unwrap();
        assert_eq!(plugin.priority(), 910);
        assert_eq!(plugin.version(), "3.9.4");
        assert!(
            plugin
                .build(&json!({"second": 1}), PluginScope::default())
                .is_ok()
        );
    }
}

#[tokio::test]
async fn path_skip_shares_quota_across_equivalent_paths() {
    let plugin = build(
        json!({"minute": 2, "limit_by": "path", "path": "/api/orders", "path_mismatch": "skip"}),
        PluginScope::default(),
    );
    let dicts = Arc::new(SharedDicts::new());
    for path in ["/api/Orders", "/api/other"] {
        let mut ctx = request(&dicts);
        ctx.request.path = path.into();
        assert_eq!(status(plugin.as_ref(), &mut ctx).await, 200);
        assert!(ctx.response.headers.is_empty());
    }
    for (path, expected) in [
        ("/api/orders/", 200),
        ("/api/%2forders%3bversion=1", 200),
        ("/api/tmp/..;version=1/orders", 429),
        ("/api/orders", 429),
    ] {
        let mut ctx = request(&dicts);
        ctx.request.path = path.into();
        assert_eq!(status(plugin.as_ref(), &mut ctx).await, expected, "{path}");
        assert_eq!(ctx.response.headers["ratelimit-limit"], "2");
    }
}

#[tokio::test]
async fn allows_six_then_blocks_with_headers_on_the_local_response() {
    let plugin = build(json!({"minute": 6, "hour": 99999}), PluginScope::default());
    let dicts = Arc::new(SharedDicts::new());
    for remaining in (0..6).rev() {
        let mut ctx = request(&dicts);
        assert_eq!(status(plugin.as_ref(), &mut ctx).await, 200);
        let headers = &ctx.response.headers;
        assert_eq!(headers["x-ratelimit-limit-minute"], "6");
        assert_eq!(
            headers["x-ratelimit-remaining-minute"],
            remaining.to_string()
        );
        assert_eq!(headers["x-ratelimit-limit-hour"], "99999");
        assert_eq!(
            headers["x-ratelimit-remaining-hour"],
            (99993 + remaining).to_string()
        );
        assert_eq!(headers["ratelimit-limit"], "6");
        assert_eq!(headers["ratelimit-remaining"], remaining.to_string());
        assert_eq!(headers["ratelimit-reset"], "2");
        assert!(!headers.contains_key("retry-after"));
    }

    let mut ctx = request(&dicts);
    let Flow::Exit(response) = plugin.access(&mut ctx).await.unwrap() else {
        panic!("request should be blocked");
    };
    let (status, headers, body) = response.render([], "test-id");
    assert_eq!(status, 429);
    assert_eq!(headers["x-ratelimit-remaining-minute"], "0");
    assert_eq!(headers["x-ratelimit-remaining-hour"], "99993");
    assert_eq!(headers["ratelimit-remaining"], "0");
    assert_eq!(headers["ratelimit-reset"], "2");
    assert_eq!(headers["retry-after"], "2");
    assert_eq!(ctx.response.headers["retry-after"], "2");
    let body: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body["message"], "API rate limit exceeded");
    let key = format!("ratelimit:{EMPTY_UUID}:{EMPTY_UUID}:127.0.0.1:1704067200000:hour");
    assert_eq!(dicts.get(COUNTERS).get(&key), Some(6));
}

#[tokio::test]
async fn equal_remaining_selects_the_longer_period_and_rolls_over_each_window() {
    let clock = Arc::new(AtomicU64::new(NOW));
    let read = clock.clone();
    let plugin = RateLimitingFactory::with_clock(move || {
        UNIX_EPOCH + Duration::from_secs(read.load(Ordering::Relaxed))
    })
    .build(
        &json!({"second": 1, "minute": 1, "hour": 2}),
        PluginScope::default(),
    )
    .ok()
    .unwrap();
    let dicts = Arc::new(SharedDicts::new());
    let mut ctx = request(&dicts);
    assert_eq!(status(plugin.as_ref(), &mut ctx).await, 200);
    assert_eq!(ctx.response.headers["ratelimit-reset"], "2");
    assert_eq!(status(plugin.as_ref(), &mut request(&dicts)).await, 429);

    clock.fetch_add(1, Ordering::Relaxed);
    let mut ctx = request(&dicts);
    assert_eq!(status(plugin.as_ref(), &mut ctx).await, 429);
    assert_eq!(ctx.response.headers["x-ratelimit-remaining-second"], "1");
    assert_eq!(ctx.response.headers["retry-after"], "1");

    clock.fetch_add(1, Ordering::Relaxed);
    let mut ctx = request(&dicts);
    assert_eq!(status(plugin.as_ref(), &mut ctx).await, 200);
    assert_eq!(ctx.response.headers["ratelimit-limit"], "2");
    assert_eq!(ctx.response.headers["ratelimit-reset"], "3540");
    assert_eq!(status(plugin.as_ref(), &mut request(&dicts)).await, 429);

    clock.store(NOW - 58 + 3600, Ordering::Relaxed);
    assert_eq!(status(plugin.as_ref(), &mut request(&dicts)).await, 200);
}

#[test]
fn timestamps_use_utc_calendar_boundaries() {
    let date = |year, month, day| Date::from_calendar_date(year, month, day).unwrap();
    let epoch = |date: Date| date.midnight().assume_utc().unix_timestamp();
    let leap_day = date(2024, Month::February, 29);
    let day = epoch(leap_day);
    let now = leap_day.with_hms(23, 59, 58).unwrap().assume_utc();
    assert_eq!(
        period_starts(now),
        [
            day + 86398,
            day + 86340,
            day + 82800,
            day,
            epoch(date(2024, Month::February, 1)),
            epoch(date(2024, Month::January, 1)),
        ]
    );
    let march = date(2024, Month::March, 1);
    assert_eq!(
        period_starts(march.midnight().assume_utc())[4],
        epoch(march)
    );
    let new_year = date(2025, Month::January, 1);
    assert_eq!(
        period_starts(new_year.midnight().assume_utc()),
        [epoch(new_year); 6]
    );
}

#[tokio::test]
async fn hidden_headers_and_custom_errors() {
    for hide in [false, true] {
        let plugin = build(
            json!({"minute": 1, "error_code": 404, "error_message": "Fake Not Found",
                   "hide_client_headers": hide, "fault_tolerant": false}),
            PluginScope::default(),
        );
        let dicts = Arc::new(SharedDicts::new());
        let mut ctx = request(&dicts);
        assert_eq!(status(plugin.as_ref(), &mut ctx).await, 200);
        assert_eq!(ctx.response.headers.is_empty(), hide);
        let Flow::Exit(response) = plugin.access(&mut request(&dicts)).await.unwrap() else {
            panic!("request should be blocked");
        };
        assert_eq!(response.headers.is_empty(), hide);
        if !hide {
            assert_eq!(response.headers["retry-after"], "2");
        }
        let (status, _, body) = response.render(["text/plain"], "test-id");
        assert_eq!(status, 404);
        assert_eq!(body, "Fake Not Found\nrequest_id: test-id\n");
    }
}

#[tokio::test]
async fn error_code_range_is_checked_when_blocking() {
    let plugin = build(
        json!({"second": 1, "error_code": 200}),
        PluginScope::default(),
    );
    let dicts = Arc::new(SharedDicts::new());
    assert_eq!(status(plugin.as_ref(), &mut request(&dicts)).await, 200);
    let result = plugin.access(&mut request(&dicts)).await;
    assert!(
        matches!(result, Err(PdkError::Internal(message)) if message == "code must be a number between 400 and 599")
    );
}

#[tokio::test]
async fn consumer_limits_compose_with_key_auth() {
    let plugin = build(json!({"minute": 1}), PluginScope::default());
    let auth = KeyAuthFactory::new(DefaultsProfile::Kyorux);
    assert!(auth.priority() > factory().priority());
    let auth = auth.build(&json!({}), PluginScope::default()).ok().unwrap();
    let dicts = Arc::new(SharedDicts::new());
    let mut store = MemoryStore::new();
    for (consumer, key) in [("alice", "key1"), ("alice", "key2"), ("bob", "key3")] {
        store.insert("consumers", json!({"id": consumer}), &[]);
        store.insert(
            "keyauth_credentials",
            json!({"id": key, "key": key, "consumer": {"id": consumer}}),
            &["key"],
        );
    }
    let store = Arc::new(store);
    for (key, expected) in [("key1", 200), ("key2", 429), ("key3", 200)] {
        let mut req = request(&dicts).request;
        req.headers.insert("apikey", HeaderValue::from_static(key));
        let mut ctx = HttpCtx::new(req, store.clone(), dicts.clone());
        assert_eq!(status(auth.as_ref(), &mut ctx).await, 200);
        assert_eq!(status(plugin.as_ref(), &mut ctx).await, expected);
    }
}

#[tokio::test]
async fn identifiers_use_kong_precedence_and_exact_scoped_keys() {
    let scope = PluginScope {
        route_id: Some("plugin-route".into()),
        service_id: Some("plugin-service".into()),
        consumer_id: Some("plugin-consumer".into()),
    };
    for (limit_by, authenticated, matched, path, header, identifier) in [
        ("ip", true, true, "/test", Some("app"), "127.0.0.1"),
        ("consumer", true, true, "/test", None, "consumer"),
        ("consumer", true, false, "/test", None, "credential"),
        ("consumer", false, false, "/test", None, "127.0.0.1"),
        ("credential", true, true, "/test", None, "credential"),
        ("credential", false, true, "/test", None, "127.0.0.1"),
        ("service", true, true, "/test", None, "matched-service"),
        ("service", true, false, "/test", None, "127.0.0.1"),
        ("path", false, true, "/test", None, "/test"),
        ("path", false, true, "/test/other", None, "127.0.0.1"),
        ("header", false, true, "/test", Some("app"), "app"),
        ("header", false, true, "/test", Some(""), ""),
        ("header", false, true, "/test", None, "127.0.0.1"),
    ] {
        let plugin = build(
            json!({"minute": 1, "limit_by": limit_by, "path": "/test", "header_name": "X_App"}),
            scope.clone(),
        );
        let dicts = Arc::new(SharedDicts::new());
        let mut ctx = request(&dicts);
        ctx.request.path = path.into();
        if let Some(header) = header {
            ctx.request
                .headers
                .append("x-app", HeaderValue::from_static(header));
            ctx.request
                .headers
                .append("x-app", HeaderValue::from_static("second"));
        }
        if authenticated {
            let consumer = matched.then(|| Consumer {
                id: "consumer".into(),
                username: None,
                custom_id: None,
            });
            let credential = Credential {
                id: "credential".into(),
                consumer_id: None,
            };
            ctx.client.authenticate(consumer, Some(credential));
        }
        ctx.route = Some(RouteRef {
            route_id: "matched-route".into(),
            service_id: matched.then(|| "matched-service".into()),
        });
        assert_eq!(status(plugin.as_ref(), &mut ctx).await, 200);
        assert_eq!(status(plugin.as_ref(), &mut ctx).await, 429);
        let key =
            format!("ratelimit:plugin-route:plugin-service:{identifier}:1704067200000:minute");
        assert_eq!(ctx.shared_dict(COUNTERS).get(&key), Some(1), "{limit_by}");
    }
}

#[tokio::test]
async fn different_ips_and_header_values_get_independent_counters() {
    let dicts = Arc::new(SharedDicts::new());
    for (limit_by, header_name) in [("ip", "x-ip"), ("header", "x-app")] {
        let plugin = build(
            json!({"minute": 1, "limit_by": limit_by, "header_name": header_name}),
            PluginScope::default(),
        );
        for i in [1, 2] {
            let mut ctx = request(&dicts);
            ctx.request.client_ip = format!("127.0.0.{i}").parse().unwrap();
            // Opaque header bytes remain distinct, even if they are invalid UTF-8.
            ctx.request
                .headers
                .insert("x-app", HeaderValue::from_bytes(&[0x80 + i]).unwrap());
            assert_eq!(status(plugin.as_ref(), &mut ctx).await, 200);
            assert_eq!(status(plugin.as_ref(), &mut ctx).await, 429);
        }
    }
}

#[tokio::test]
async fn fractional_limits_use_kong_number_headers() {
    let plugin = build(json!({"second": 1.1}), PluginScope::default());
    let dicts = Arc::new(SharedDicts::new());
    let mut ctx = request(&dicts);
    assert_eq!(status(plugin.as_ref(), &mut ctx).await, 200);
    assert_eq!(ctx.response.headers["ratelimit-limit"], "1.1");
    assert_eq!(ctx.response.headers["ratelimit-remaining"], "0.1");
    assert_eq!(status(plugin.as_ref(), &mut request(&dicts)).await, 200);
    assert_eq!(status(plugin.as_ref(), &mut request(&dicts)).await, 429);
    assert_eq!(number_header(0.00001), "1e-05");
    assert_eq!(number_header(2e14), "2e+14");
}

#[test]
fn schema_validates_kong_cases_and_rejects_unsupported_fields() {
    let factory = factory();
    for config in [
        json!({"second": 10}),
        json!({"second": 10, "minute": 20, "hour": 30, "day": 40, "month": 50, "year": 60}),
        json!({"second": 10, "limit_by": "header", "header_name": "X-App-Version"}),
        json!({"second": 10, "limit_by": "path", "path": "/request/%2F"}),
        json!({"second": 10, "policy": "local", "redis_ssl_verify": true,
               "redis": {"host": "redis.example", "port": 6380}}),
        json!({"second": 10, "policy": "local", "sync_rate": -1, "redis_port": 6379,
               "redis": {"port": 6379.0, "timeout": 2000, "database": 0, "ssl": false,
                         "ssl_verify": false, "host": null}}),
    ] {
        assert!(
            factory.build(&config, PluginScope::default()).is_ok(),
            "{config}"
        );
    }

    for (config, field, message) in [
        (
            json!({}),
            "config",
            "at least one of these fields must be non-empty: 'config.second', 'config.minute', 'config.hour', 'config.day', 'config.month', 'config.year'",
        ),
        (
            json!({"second": 20, "hour": 10}),
            "config",
            "The limit for hour(10.0) cannot be lower than the limit for second(20.0)",
        ),
        (
            json!({"month": 60, "year": 50}),
            "config",
            "The limit for year(50.0) cannot be lower than the limit for month(60.0)",
        ),
        (
            json!({"second": 10, "limit_by": "header"}),
            "config.header_name",
            "required field missing",
        ),
        (
            json!({"second": 10, "limit_by": "path"}),
            "config.path",
            "required field missing",
        ),
        (
            json!({"second": 10, "limit_by": "somewhere"}),
            "config.limit_by",
            "expected one of: consumer, credential, ip, service, header, path",
        ),
        (
            json!({"second": 10, "path": "bad"}),
            "config.path",
            "should start with: /",
        ),
        (
            json!({"second": 10, "path": "/bad//path"}),
            "config.path",
            "must not have empty segments",
        ),
        (
            json!({"second": 10, "path": "/bad%p0%20"}),
            "config.path",
            "invalid url-encoded value: '%p0___'",
        ),
        (
            json!({"second": 10, "header_name": "bad name"}),
            "config.header_name",
            "bad header name",
        ),
        (
            json!({"second": 0}),
            "config.second",
            "value must be greater than 0",
        ),
        (
            json!({"second": "10"}),
            "config.second",
            "expected a number",
        ),
        (
            json!({"second": 10, "error_code": -1}),
            "config.error_code",
            "value must be greater than 0",
        ),
        (
            json!({"second": 10, "error_message": ""}),
            "config.error_message",
            "length must be at least 1",
        ),
        (
            json!({"second": 10, "fault_tolerant": "yes"}),
            "config.fault_tolerant",
            "expected a boolean",
        ),
        (
            json!({"second": 10, "policy": "cluster"}),
            "config.policy",
            "expected one of: local, redis",
        ),
        (
            json!({"second": 10, "policy": "redis"}),
            "config.redis.host",
            "required field missing",
        ),
        (
            json!({"second": 10, "sync_rate": 0.02}),
            "config",
            "sync_rate can only be used with the redis policy",
        ),
        (
            json!({"second": 10, "redis": {"port": null}}),
            "config.redis.port",
            "required field missing",
        ),
        (
            json!({"second": 10, "redis": {"tls": false}}),
            "config.redis.tls",
            "unknown field",
        ),
        (
            json!({"second": 10, "route_id": "untrusted"}),
            "config.route_id",
            "unknown field",
        ),
    ] {
        let errors = factory
            .build(&config, PluginScope::default())
            .err()
            .unwrap();
        assert!(
            errors
                .iter()
                .any(|e| e.path == field && e.message.contains(message)),
            "{config}: {errors:?}"
        );
    }
}

#[test]
fn redis_schema_defaults_and_sync_modes() {
    let read = |config| Config::read(&config);
    let config = read(json!({"day": 3, "policy": "redis", "redis": {"host": "redis"}})).unwrap();
    assert_eq!(config.sync_interval, None);
    assert!(config.fault_tolerant);
    let redis = config.redis.unwrap();
    assert_eq!(redis.host, "redis");
    assert_eq!(redis.port, 6379);
    assert_eq!(redis.timeout, Duration::from_secs(2));
    assert_eq!(redis.database, 0);
    assert!(redis.username.is_none() && redis.password.is_none() && redis.server_name.is_none());
    assert!(!redis.ssl && !redis.ssl_verify);

    let config = read(json!({
        "day": 3, "policy": "redis", "sync_rate": 0.02, "fault_tolerant": false,
        "redis": {"host": "[::1]", "password": "", "database": 3, "ssl": true, "ssl_verify": true},
        "redis_timeout": 1100, "redis_port": 6380, "redis_server_name": "redis.example"
    }))
    .unwrap();
    assert_eq!(config.sync_interval, Some(Duration::from_millis(20)));
    assert!(!config.fault_tolerant);
    let redis = config.redis.unwrap();
    assert_eq!(redis.host, "::1");
    assert_eq!(redis.port, 6380);
    assert_eq!(redis.timeout, Duration::from_millis(1100));
    assert_eq!(redis.database, 3);
    assert!(redis.ssl && redis.ssl_verify);
    assert!(redis.password.is_none());
    assert_eq!(redis.server_name.as_deref(), Some("redis.example"));

    let config = read(json!({"day":3, "policy":"redis", "redis":{
        "host":"redis", "password":"{vault://env/cargo-pkg-name}"}}))
    .unwrap();
    assert_eq!(
        config.redis.unwrap().password.as_deref(),
        Some(env!("CARGO_PKG_NAME"))
    );

    for (field, value) in [
        ("host", json!("localhost:6379")),
        ("port", json!(null)),
        ("port", json!(65536)),
        ("timeout", json!(0.01)),
        ("timeout", json!(2147483647)),
        ("database", json!("0")),
        ("username", json!(10)),
        ("password", json!("{vault://other/redis}")),
        ("ssl", json!("yes")),
        ("ssl_verify", json!(1)),
        ("server_name", json!("127.0.0.1")),
        ("tls", json!(true)),
    ] {
        let mut config = json!({"day": 3, "policy": "redis", "redis": {"host": "redis"}});
        config["redis"][field] = value;
        let errors = read(config).err().unwrap();
        assert_eq!(errors[0].path, format!("config.redis.{field}"));
    }

    for rate in [-2.0, 0.0, 0.019, 1e100] {
        let errors = read(json!({
            "day": 3, "policy": "redis", "redis_host": "redis", "sync_rate": rate
        }))
        .err()
        .unwrap();
        assert_eq!(errors[0].path, "config.sync_rate");
    }

    let errors = read(json!({
        "day": 3, "policy": "redis", "redis_ssl": "yes", "redis": {"host": "redis", "ssl": false}
    }))
    .err()
    .unwrap();
    assert_eq!(errors[0].path, "config.redis_ssl");
}

#[test]
fn redis_keys_use_millisecond_utc_starts_and_preserve_identifier_bytes() {
    let prefix = format!("ratelimit:{EMPTY_UUID}:service:").into_bytes();
    let prefix = [prefix.as_slice(), b"app:\xff"].concat();
    let now = OffsetDateTime::from_unix_timestamp(NOW as i64).unwrap();
    let starts: [i64; 6] = [
        1704067258000,
        1704067200000,
        1704067200000,
        1704067200000,
        1704067200000,
        1704067200000,
    ];
    for (((period, ttl), start), expected_ms) in
        PERIODS.into_iter().zip(period_starts(now)).zip(starts)
    {
        let usage = Usage::new(&prefix, period, ttl, start, 1.0);
        assert_eq!(
            usage.key,
            [
                prefix.as_slice(),
                format!(":{expected_ms}:{period}").as_bytes()
            ]
            .concat()
        );
    }
}
