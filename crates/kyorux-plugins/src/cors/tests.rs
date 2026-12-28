use kyorux_pdk::{DefaultsProfile, MemoryStore, RequestInfo, SharedDicts};
use serde_json::json;

use super::*;

fn plugin(config: Value) -> Arc<dyn PluginInstance> {
    CorsFactory
        .build(&config, PluginScope::default())
        .unwrap_or_else(|errors| panic!("{errors:?}"))
}

fn request(method: Method, origin: Option<&str>, preflight: bool) -> HttpCtx {
    let mut headers = HeaderMap::new();
    if let Some(origin) = origin {
        headers.insert(ORIGIN, header_value(origin));
    }
    if preflight {
        headers.insert(ACCESS_CONTROL_REQUEST_METHOD, header_value("GET"));
    }
    HttpCtx::new(
        RequestInfo {
            method,
            scheme: "http".into(),
            host: "gateway.test".into(),
            path: "/request".into(),
            raw_query: None,
            headers,
            client_ip: "127.0.0.1".parse().unwrap(),
        },
        Arc::new(MemoryStore::new()),
        Arc::new(SharedDicts::default()),
    )
}

async fn preflight(plugin: &dyn PluginInstance, ctx: &mut HttpCtx) -> HeaderMap {
    let Flow::Exit(response) = plugin.access(ctx).await.unwrap() else {
        panic!("preflight should exit locally");
    };
    let (status, headers, body) = response.render([], "request-id");
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[CONTENT_LENGTH], "0");
    assert!(body.is_empty());
    ctx.response.status = Some(status);
    ctx.response.headers = headers.clone();
    plugin.header_filter(ctx).unwrap();
    assert_eq!(ctx.response.headers, headers);
    headers
}

#[test]
fn schema_origins_and_methods() {
    for (origin, method) in ["*", "example.com", r".*\.example(?:-foo)?\.com"]
        .into_iter()
        .cycle()
        .zip(METHODS)
    {
        plugin(json!({"origins": [origin], "methods": [method]}));
    }
    let errors = CorsFactory
        .build(
            &json!({
                "origins": [r".*.example.com", "invalid_**regex", "a(?=b)", "a++"],
                "methods": ["FAKE"],
            }),
            PluginScope::default(),
        )
        .err()
        .unwrap();
    assert_eq!(
        errors,
        [
            ConfigError::new(
                "config.origins[1]",
                "'invalid_**regex' is not a valid regex"
            ),
            ConfigError::new("config.origins[2]", "'a(?=b)' is not a valid regex"),
            ConfigError::new("config.origins[3]", "'a++' is not a valid regex"),
            ConfigError::new(
                "config.methods[0]",
                "expected one of: GET, HEAD, PUT, PATCH, POST, DELETE, OPTIONS, TRACE, CONNECT"
            ),
        ]
    );
}

#[test]
fn schema_types_required_booleans_and_scope() {
    let errors = CorsFactory
        .build(
            &json!({
                "origins": "*",
                "headers": ["", null, 2, "line\0break"],
                "exposed_headers": "x-token",
                "max_age": "23",
                "credentials": null,
                "private_network": 1,
                "preflight_continue": "false",
                "unknown": true,
            }),
            PluginScope::default(),
        )
        .err()
        .unwrap();
    assert_eq!(
        errors,
        [
            ConfigError::new("config.origins", "expected an array"),
            ConfigError::new("config.headers[0]", "length must be at least 1"),
            ConfigError::new("config.headers[1]", "required field missing"),
            ConfigError::new("config.headers[2]", "expected a string"),
            ConfigError::new(
                "config.headers[3]",
                "NUL is not supported in a header value"
            ),
            ConfigError::new("config.exposed_headers", "expected an array"),
            ConfigError::new("config.max_age", "expected a number"),
            ConfigError::new("config.credentials", "required field missing"),
            ConfigError::new("config.private_network", "expected a boolean"),
            ConfigError::new("config.preflight_continue", "expected a boolean"),
            ConfigError::new("config.unknown", "unknown field"),
        ]
    );
    let scope = PluginScope {
        consumer_id: Some("consumer".into()),
        ..PluginScope::default()
    };
    assert_eq!(
        CorsFactory.build(&Value::Null, scope).err().unwrap(),
        [ConfigError::new("consumer", "value must be null")]
    );
}

#[tokio::test]
async fn defaults_in_both_profiles() {
    for profile in [DefaultsProfile::Kyorux, DefaultsProfile::Kong] {
        let registry = crate::registry(profile);
        let cors = registry.iter().find(|f| f.name() == "cors").unwrap();
        let key_auth = registry.iter().find(|f| f.name() == "key-auth").unwrap();
        assert_eq!(cors.priority(), 2000);
        assert!(cors.priority() > key_auth.priority());
        assert_eq!(cors.version(), crate::KONG_VERSION);

        for config in [Value::Null, json!({"origins": []})] {
            let cors = cors.build(&config, PluginScope::default()).ok().unwrap();
            let mut ctx = request(Method::OPTIONS, Some("https://example.test"), true);
            let headers = preflight(&*cors, &mut ctx).await;
            assert_eq!(headers[ACCESS_CONTROL_ALLOW_ORIGIN], "*");
            assert_eq!(headers[ACCESS_CONTROL_ALLOW_METHODS], METHODS.join(","));
            for name in [
                VARY,
                ACCESS_CONTROL_ALLOW_CREDENTIALS,
                ACCESS_CONTROL_ALLOW_HEADERS,
                ACCESS_CONTROL_EXPOSE_HEADERS,
                ACCESS_CONTROL_MAX_AGE,
                ALLOW_PRIVATE_NETWORK,
            ] {
                assert!(!headers.contains_key(name));
            }
        }
    }
}

#[tokio::test]
async fn configured_preflight_and_ordinary_response() {
    let cors = plugin(json!({
        "origins": ["https://configured.test:443"],
        "headers": ["origin", "type", "accepts"],
        "methods": ["GET", "PUT"],
        "exposed_headers": ["x-auth-token", "x-other"],
        "max_age": -2.5,
        "credentials": true,
        "private_network": true,
    }));
    for (requested, allowed) in [("true", true), ("True", false)] {
        let mut ctx = request(Method::OPTIONS, Some("https://other.test"), true);
        ctx.request
            .headers
            .insert(REQUEST_PRIVATE_NETWORK, header_value(requested));
        ctx.request
            .headers
            .insert(ACCESS_CONTROL_REQUEST_HEADERS, header_value("x-ignored"));
        ctx.response.headers.insert(VARY, header_value("Accept"));
        let headers = preflight(&*cors, &mut ctx).await;
        assert_eq!(
            headers[ACCESS_CONTROL_ALLOW_ORIGIN],
            "https://configured.test:443"
        );
        assert_eq!(headers[ACCESS_CONTROL_ALLOW_HEADERS], "origin,type,accepts");
        assert_eq!(headers[ACCESS_CONTROL_ALLOW_METHODS], "GET,PUT");
        assert_eq!(headers[ACCESS_CONTROL_MAX_AGE], "-2.5");
        assert_eq!(headers[ACCESS_CONTROL_ALLOW_CREDENTIALS], "true");
        assert_eq!(headers.get_all(VARY).iter().collect::<Vec<_>>(), ["Origin"]);
        assert_eq!(headers.contains_key(ALLOW_PRIVATE_NETWORK), allowed);
        assert!(!headers.contains_key(ACCESS_CONTROL_EXPOSE_HEADERS));
    }

    for status in [
        StatusCode::OK,
        StatusCode::UNAUTHORIZED,
        StatusCode::NOT_FOUND,
        StatusCode::INTERNAL_SERVER_ERROR,
        StatusCode::BAD_GATEWAY,
    ] {
        let mut ctx = request(Method::GET, None, false);
        assert!(matches!(
            cors.access(&mut ctx).await.unwrap(),
            Flow::Continue
        ));
        ctx.response.status = Some(status);
        ctx.response
            .headers
            .insert(VARY, header_value("Accept-Encoding"));
        cors.header_filter(&mut ctx).unwrap();
        assert_eq!(ctx.response.status, Some(status));
        let headers = ctx.response.headers;
        assert_eq!(
            headers[ACCESS_CONTROL_ALLOW_ORIGIN],
            "https://configured.test:443"
        );
        assert_eq!(headers[ACCESS_CONTROL_ALLOW_CREDENTIALS], "true");
        assert_eq!(
            headers[ACCESS_CONTROL_EXPOSE_HEADERS],
            "x-auth-token,x-other"
        );
        assert_eq!(
            headers.get_all(VARY).iter().collect::<Vec<_>>(),
            ["Accept-Encoding", "Origin"]
        );
        assert!(!headers.contains_key(ACCESS_CONTROL_ALLOW_METHODS));
        assert!(!headers.contains_key(ACCESS_CONTROL_MAX_AGE));
    }
}

#[tokio::test]
async fn delegated_preflight_leaves_the_response_head_alone() {
    let cors = plugin(json!({
        "preflight_continue": true,
        "exposed_headers": ["x-token"],
    }));
    for (origin, method, requested_method, delegated) in [
        (Some("https://example.test"), Method::OPTIONS, true, true),
        (Some("https://example.test"), Method::OPTIONS, false, false),
        (Some(""), Method::OPTIONS, true, false),
        (None, Method::OPTIONS, true, false),
        (Some("https://example.test"), Method::GET, true, false),
    ] {
        let mut ctx = request(method, origin, requested_method);
        assert!(matches!(
            cors.access(&mut ctx).await.unwrap(),
            Flow::Continue
        ));
        assert!(ctx.response.headers.is_empty());
        ctx.response.status = Some(StatusCode::CREATED);
        ctx.response
            .headers
            .insert(ACCESS_CONTROL_ALLOW_ORIGIN, header_value("upstream.test"));
        cors.header_filter(&mut ctx).unwrap();
        assert_eq!(ctx.response.status, Some(StatusCode::CREATED));
        let headers = ctx.response.headers;
        assert_eq!(
            headers[ACCESS_CONTROL_ALLOW_ORIGIN],
            if delegated { "upstream.test" } else { "*" }
        );
        assert_eq!(
            headers.contains_key(ACCESS_CONTROL_EXPOSE_HEADERS),
            !delegated
        );
        assert!(!headers.contains_key(ACCESS_CONTROL_ALLOW_METHODS));
    }
}

#[tokio::test]
async fn wildcard_credentials_and_reflected_headers() {
    let cors = plugin(json!({"origins": ["*"], "credentials": true, "headers": []}));
    let mut ctx = request(Method::OPTIONS, Some("https://example.test:443"), true);
    ctx.request
        .headers
        .insert(ACCESS_CONTROL_REQUEST_METHOD, header_value(""));
    ctx.request.headers.insert(
        ACCESS_CONTROL_REQUEST_HEADERS,
        header_value("origin, accepts"),
    );
    ctx.request
        .headers
        .append(ACCESS_CONTROL_REQUEST_HEADERS, header_value("ignored"));
    let headers = preflight(&*cors, &mut ctx).await;
    assert_eq!(
        headers[ACCESS_CONTROL_ALLOW_ORIGIN],
        "https://example.test:443"
    );
    assert_eq!(headers[ACCESS_CONTROL_ALLOW_CREDENTIALS], "true");
    assert_eq!(headers[ACCESS_CONTROL_ALLOW_HEADERS], "origin, accepts");
    assert_eq!(headers[VARY], "Origin");

    for origins in [json!(["*"]), json!(["ignored.test", "*"])] {
        let mixed = origins.as_array().unwrap().len() > 1;
        let cors = plugin(json!({"origins": origins, "credentials": true}));
        for origin in [None, Some(""), Some("https://example.test:443")] {
            let provided = origin.is_some_and(|s| !s.is_empty());
            let mut ctx = request(Method::GET, origin, false);
            cors.header_filter(&mut ctx).unwrap();
            let headers = ctx.response.headers;
            let allowed = headers.get(ACCESS_CONTROL_ALLOW_ORIGIN);
            let expected = if provided {
                origin
            } else {
                (!mixed).then_some("*")
            };
            assert_eq!(allowed.and_then(|h| h.to_str().ok()), expected);
            assert_eq!(
                headers.contains_key(ACCESS_CONTROL_ALLOW_CREDENTIALS),
                provided || mixed
            );
            assert_eq!(
                headers.get_all(VARY).iter().count(),
                usize::from(mixed) + usize::from(provided)
            );
        }
    }
}

#[tokio::test]
async fn empty_and_escaped_header_values() {
    let cors = plugin(json!({
        "methods": [],
        "max_age": 0.00001,
        "exposed_headers": ["line\r\nbreak", "a\tb"],
    }));
    let mut ctx = request(Method::OPTIONS, Some("https://example.test"), true);
    ctx.request
        .headers
        .insert(ACCESS_CONTROL_REQUEST_HEADERS, header_value(""));
    let headers = preflight(&*cors, &mut ctx).await;
    assert_eq!(headers[ACCESS_CONTROL_ALLOW_METHODS], " ");
    assert_eq!(headers[ACCESS_CONTROL_ALLOW_HEADERS], " ");
    assert_eq!(headers[ACCESS_CONTROL_MAX_AGE], "1e-05");

    let mut ctx = request(Method::GET, None, false);
    cors.header_filter(&mut ctx).unwrap();
    assert_eq!(
        ctx.response.headers[ACCESS_CONTROL_EXPOSE_HEADERS],
        "line%0D%0Abreak,a\tb"
    );
}

#[tokio::test]
async fn regex_and_exact_origin_vectors() {
    let origins = [
        "http://evil.test",
        "http://foo.test",
        "http://foo.test.evil.test",
        "http://something.foo.test",
        "http://evilfoo.test",
        "http://foo.test:80",
        "http://foo.test:8000",
        "https://foo.test:8000",
        "http://foo.test:90",
        "http://foobtest",
        "https://bar.test:1234",
    ];
    let vectors: &[(&[&str], &[usize])] = &[
        (&[r"foo\.test"], &[1, 5, 6, 7, 8]),
        (&[r"(.*[./])?foo\.test"], &[1, 3, 5, 6, 7, 8]),
        (&[r"(.*[./])?foo\.test:8000"], &[6, 7]),
        (&[r"https://(.*[.])?foo\.test:8000"], &[7]),
        (&[r"^http://(.*[.])?foo\.test(:(80|90))?$"], &[1, 3, 5, 8]),
        (&["foo.test", "bar.test"], &[]),
        (&["http://foo.test", "https://bar.test:1234"], &[1, 5, 10]),
        (&["bar.test", r"foo\.test"], &[1, 5, 6, 7, 8]),
        (&["bar.test", r"(.*\.)?foo\.test"], &[1, 3, 5, 6, 7, 8]),
        (&["bar.test", r"(.*[./])?foo\.test:8000"], &[6, 7]),
        (&["bar.test", r"https://(.*\.)?foo\.test:8000"], &[7]),
        // Rust-only: every branch must match the whole origin. Kong anchors only the last one.
        (&[r"foo\.test|bar\.test"], &[1, 5, 6, 7, 8, 10]),
    ];
    for (configured, accepted) in vectors {
        let cors = plugin(json!({"origins": configured}));
        for (i, origin) in origins.iter().copied().enumerate() {
            let mut ctx = request(Method::OPTIONS, Some(origin), true);
            let headers = preflight(&*cors, &mut ctx).await;
            let expected = accepted
                .contains(&i)
                .then(|| origin.strip_suffix(":80").unwrap_or(origin));
            let actual = headers
                .get(ACCESS_CONTROL_ALLOW_ORIGIN)
                .and_then(|h| h.to_str().ok());
            assert_eq!(actual, expected, "{configured:?} against {origin}");
            assert_eq!(headers[VARY], "Origin");
        }
    }

    for fixed in ["foo.test", "https://bar.test:1234"] {
        let cors = plugin(json!({"origins": [fixed]}));
        for origin in origins {
            let mut ctx = request(Method::OPTIONS, Some(origin), true);
            assert_eq!(
                preflight(&*cors, &mut ctx).await[ACCESS_CONTROL_ALLOW_ORIGIN],
                fixed
            );
        }
    }
}

#[test]
fn header_filter_replaces_or_clears_the_upstream_origin() {
    let cors = plugin(json!({"origins": ["allowed.test", "other.test"], "credentials": true}));
    for origin in [
        Some("allowed.test"),
        Some("not-allowed.test"),
        Some(""),
        None,
    ] {
        let mut ctx = request(Method::GET, origin, false);
        ctx.response.status = Some(StatusCode::OK);
        ctx.response
            .headers
            .append(ACCESS_CONTROL_ALLOW_ORIGIN, header_value("*"));
        ctx.response
            .headers
            .append(ACCESS_CONTROL_ALLOW_ORIGIN, header_value("upstream.test"));
        ctx.response
            .headers
            .insert("response-header", header_value("is-added"));
        cors.header_filter(&mut ctx).unwrap();
        let response = ctx.response.headers;
        let actual: Vec<_> = response
            .get_all(ACCESS_CONTROL_ALLOW_ORIGIN)
            .iter()
            .collect();
        let expected: Vec<_> = origin
            .filter(|s| *s == "allowed.test")
            .into_iter()
            .collect();
        assert_eq!(actual, expected);
        assert_eq!(response["response-header"], "is-added");
        assert_eq!(response[ACCESS_CONTROL_ALLOW_CREDENTIALS], "true");
        assert_eq!(response[VARY], "Origin");
    }
}

#[test]
fn max_age_uses_lua_number_format() {
    for (number, expected) in [
        (0.0, "0"),
        (-0.0, "-0"),
        (1e-5, "1e-05"),
        (1e14, "1e+14"),
        (-1e14, "-1e+14"),
        (1.123456789012345, "1.1234567890123"),
    ] {
        assert_eq!(number_header(number), expected);
    }
}

#[test]
fn rejects_oversized_origin_patterns_without_echoing_them() {
    let long = "a".repeat(8193);
    let errors = CorsFactory
        .build(&json!({"origins":[long]}), PluginScope::default())
        .err()
        .unwrap();
    assert!(errors[0].path.contains("origins"));
    assert!(errors[0].message.contains("8192"));
    assert!(!errors[0].message.contains(&long));
}

#[tokio::test]
async fn alternation_matches_the_whole_origin() {
    // Rust-only: Kong appends an end anchor to the last alternative.
    let plugin =
        plugin(json!({"origins": [r"a\.example\.com|b\.example\.com"], "credentials": true}));
    for (origin, allowed) in [
        ("https://a.example.com", true),
        ("https://b.example.com", true),
        ("https://a.example.com.other.test", false),
        ("https://extra.b.example.com", false),
    ] {
        let mut ctx = request(Method::OPTIONS, Some(origin), true);
        let headers = preflight(plugin.as_ref(), &mut ctx).await;
        assert_eq!(
            headers.contains_key(ACCESS_CONTROL_ALLOW_ORIGIN),
            allowed,
            "{origin}"
        );
    }
}
