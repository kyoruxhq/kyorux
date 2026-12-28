use std::time::Duration;

use kyorux_pdk::{
    Consumer, Credential, DefaultsProfile, LocalBody, MemoryStore, RequestInfo, RouteRef,
    SharedDicts,
};
use serde_json::json;

use crate::{acl::AuthenticatedGroups, auth::OAuth2Identity, oidc::OidcIdentity};

use super::*;

const ROUTE: &str = "11111111-2222-4333-8444-555555555555";

fn request(line: &'static [u8]) -> HttpCtx {
    let mut ctx = HttpCtx::new(
        RequestInfo {
            method: Method::GET,
            scheme: "http".into(),
            host: "example.test".into(),
            path: "/data".into(),
            raw_query: None,
            headers: HeaderMap::new(),
            client_ip: "127.0.0.1".parse().unwrap(),
        },
        Arc::new(MemoryStore::default()),
        Arc::new(SharedDicts::new()),
    );
    ctx.request_line = Bytes::from_static(line);
    ctx.route = Some(RouteRef {
        route_id: ROUTE.into(),
        service_id: None,
    });
    ctx
}

fn plugin(settings: Value) -> ProxyCache {
    ProxyCache {
        config: Config::read(&settings, DefaultsProfile::Kyorux).unwrap(),
        cache: Arc::default(),
    }
}

#[test]
fn schema_defaults_and_validation() {
    let config = Config::read(&json!({"strategy": "memory"}), DefaultsProfile::Kyorux).unwrap();
    assert_eq!(config.response_code, [200, 301, 404]);
    assert_eq!(config.request_method, ["GET", "HEAD"]);
    assert_eq!(config.content_type, ["text/plain", "application/json"]);
    assert_eq!(config.cache_ttl, 300);
    assert_eq!(config.dictionary, "kong_db_cache");
    assert!(
        !config.cache_control
            && config.respect_authorization
            && !config.cache_set_cookie
            && !config.ignore_uri_case
    );
    assert!(config.age_header && config.status_header && config.key_header);

    for (fields, path) in [
        (json!({}), "config.strategy"),
        (json!({"strategy": "redis"}), "config.strategy"),
        (
            json!({"strategy": "memory", "response_code": []}),
            "config.response_code",
        ),
        (
            json!({"strategy": "memory", "response_code": [99]}),
            "config.response_code[0]",
        ),
        (
            json!({"strategy": "memory", "response_code": [900.5]}),
            "config.response_code[0]",
        ),
        (
            json!({"strategy": "memory", "response_code": ["200"]}),
            "config.response_code[0]",
        ),
        (
            json!({"strategy": "memory", "request_method": ["DELETE"]}),
            "config.request_method[0]",
        ),
        (
            json!({"strategy": "memory", "cache_ttl": 0}),
            "config.cache_ttl",
        ),
        (
            json!({"strategy": "memory", "respect_authorization": "yes"}),
            "config.respect_authorization",
        ),
        (
            json!({"strategy": "memory", "storage_ttl": 1.5}),
            "config.storage_ttl",
        ),
        (
            json!({"strategy": "memory", "memory": {"dictionary_name": "unknown"}}),
            "config.memory.dictionary_name",
        ),
        (
            json!({"strategy": "memory", "response_headers": {"Age": false}}),
            "config.response_headers.Age",
        ),
    ] {
        let Err(errors) = Config::read(&fields, DefaultsProfile::Kyorux) else {
            panic!("accepted {fields}");
        };
        assert_eq!(errors[0].path, path, "{fields}");
    }
    assert!(
        Config::read(
            &json!({
                "strategy": "memory",
                "response_code": [100, 200.0, 900],
                "request_method": [],
                "content_type": ["*/text", "*", "Application/JSON; charset=UTF-8"],
                "storage_ttl": -1,
                "memory": {"dictionary_name": "kong_db_cache_miss"},
                "vary_query_params": ["tag"],
                "vary_headers": ["x-variant"],
            }),
            DefaultsProfile::Kyorux
        )
        .is_ok()
    );
}

#[test]
fn key_vectors_match_lua_sorting_and_request_line() {
    assert_eq!(
        key::params(b"b=2&a=z&a=1&flag&empty=&raw=%FF%2b+%00", &[]).unwrap(),
        b"a=1,z:b=2:empty=:flag:raw=\xff+ \x00"
    );
    assert_eq!(
        key::params(b"b=2&a=z&a=1", &["b".into(), "missing".into(), "a".into()]).unwrap(),
        b"b=2:a=1,z"
    );
    assert!(key::params(b"flag&flag=1", &[]).is_err());

    let mut ctx = request(b"GET /DaTa?ignored=1&tag=z&flag&tag=a HTTP/1.1");
    ctx.upstream
        .headers
        .append("x-variant", HeaderValue::from_static("z"));
    ctx.upstream
        .headers
        .append("x-variant", HeaderValue::from_static("a"));
    let config = Config::read(
        &json!({
            "strategy": "memory", "ignore_uri_case": true,
            "vary_query_params": ["tag", "flag"], "vary_headers": ["X-Variant"],
        }),
        DefaultsProfile::Kyorux,
    )
    .unwrap();
    let digest = key::digest(&ctx, &config, false).unwrap().unwrap();
    assert_eq!(
        key::hex(&digest),
        "3b3831e28841e4b987de0a214dde983cf303310476e58359bbf1f49062a7d72c"
    );
    let storage_digest = key::storage_digest(&ctx, &digest, &config);
    ctx.upstream.headers.remove("x-variant");
    ctx.upstream
        .headers
        .append("x-variant", HeaderValue::from_static("a"));
    ctx.upstream
        .headers
        .append("x-variant", HeaderValue::from_static("z"));
    assert_eq!(key::digest(&ctx, &config, false).unwrap(), Some(digest));
    assert_ne!(key::storage_digest(&ctx, &digest, &config), storage_digest);
    ctx.client.authenticate(
        Some(Consumer {
            id: "consumer".into(),
            username: None,
            custom_id: None,
        }),
        None,
    );
    assert_ne!(key::digest(&ctx, &config, false).unwrap(), Some(digest));
    ctx.route.as_mut().unwrap().route_id = "another-route".into();
    let with_route = key::digest(&ctx, &config, false).unwrap();
    ctx.route = None;
    let global = key::digest(&ctx, &config, false).unwrap();
    assert_ne!(with_route, global);
    ctx.client.authenticate(None, None);
    assert_ne!(key::digest(&ctx, &config, false).unwrap(), global);
}

fn response(ctx: &mut HttpCtx, cache_control: &'static str) {
    ctx.response.status = Some(StatusCode::OK);
    ctx.response.set_header(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    ctx.response.set_header(
        header::CACHE_CONTROL,
        HeaderValue::from_static(cache_control),
    );
}

#[test]
fn mime_parameters_are_exact_and_case_sensitive() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("Application/JSON; Charset=UTF-8; key=\"a;b\""),
    );
    assert!(content_matches(
        &headers,
        &["application/*; key=\"a;b\"; charset=UTF-8".into()]
    ));
    assert!(!content_matches(
        &headers,
        &["application/json; charset=utf-8; key=\"a;b\"".into()]
    ));
    assert!(!content_matches(&headers, &["*/*".into()]));
    assert!(!content_matches(&headers, &["application/json;".into()]));
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/xml;"),
    );
    assert!(!content_matches(&headers, &["application/xml".into()]));
}

#[test]
fn cache_control_uses_shared_max_age_and_expires() {
    let now = 784111700;
    let mut headers = HeaderMap::new();
    for date in [
        "Sun, 06 Nov 1994 08:49:37 GMT",
        "Monday, 06-Nov-94 08:49:37 UTC",
        "Sun Nov  6 08:49:37 1994",
    ] {
        headers.insert(header::EXPIRES, HeaderValue::from_static(date));
        assert_eq!(Directives::read(&headers).response_ttl(&headers, now), 77.0);
    }
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, Max-Age=10"),
    );
    assert_eq!(Directives::read(&headers).response_ttl(&headers, now), 10.0);
    headers.append(
        header::CACHE_CONTROL,
        HeaderValue::from_static("s-maxage=0"),
    );
    assert_eq!(Directives::read(&headers).response_ttl(&headers, now), 0.0);
}

#[tokio::test]
async fn phase_flow_publishes_only_complete_bodies_and_replays_headers() {
    let plugin = plugin(json!({"strategy": "memory", "cache_control": true, "storage_ttl": 60}));
    let mut miss = request(b"GET /data HTTP/1.1");
    assert!(matches!(
        plugin.access(&mut miss).await.unwrap(),
        Flow::Continue
    ));
    assert_eq!(miss.response.headers[CACHE_STATUS], "Miss");
    response(&mut miss, "max-age=20, s-maxage=5");
    miss.response
        .headers
        .append("x-result", HeaderValue::from_static("one"));
    miss.response
        .headers
        .append("x-result", HeaderValue::from_static("two"));
    miss.response
        .headers
        .insert(header::AGE, HeaderValue::from_static("40"));
    miss.response.headers.insert(
        header::TRANSFER_ENCODING,
        HeaderValue::from_static("chunked"),
    );
    miss.response
        .headers
        .insert("ratelimit-remaining", HeaderValue::from_static("17"));
    plugin.header_filter(&mut miss).unwrap();
    assert!(miss.filter_response_body);
    plugin.body_filter(&mut miss, b"\x00\xff", false).unwrap();

    let mut only_cached = request(b"GET /data HTTP/1.1");
    only_cached.upstream.headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("only-if-cached"),
    );
    let Flow::Exit(response) = plugin.access(&mut only_cached).await.unwrap() else {
        panic!("only-if-cached missed without a 504");
    };
    assert_eq!(response.status, 504);

    plugin.body_filter(&mut miss, b"done", true).unwrap();
    let factory = ProxyCacheFactory {
        cache: plugin.cache.clone(),
        ..Default::default()
    };
    let digest = key::digest(&miss, &plugin.config, false).unwrap().unwrap();
    let record = factory.inspect("kong_db_cache", &digest).unwrap();
    assert_eq!(record["version"], 2);
    assert_eq!(record["body_len"], 6);
    assert_eq!(record["headers"]["x-result"], json!(["one", "two"]));
    assert_eq!(record["headers"]["age"], "40");
    assert!(record.get("req_body").is_none());
    let Flow::Exit(response) = plugin.access(&mut only_cached).await.unwrap() else {
        panic!("complete response was not cached");
    };
    assert_eq!(
        response.body,
        LocalBody::Bytes(Bytes::from_static(b"\x00\xffdone"))
    );
    assert_eq!(response.headers[CACHE_STATUS], "Hit");
    assert_ne!(response.headers[header::AGE], "40");
    assert_eq!(response.headers.get_all("x-result").iter().count(), 2);
    assert!(!response.headers.contains_key(header::TRANSFER_ENCODING));
    assert!(!response.headers.contains_key("ratelimit-remaining"));

    let mut moved = request(b"GET /data HTTP/1.1");
    moved.route.as_mut().unwrap().service_id = Some("new-service".into());
    assert!(matches!(
        plugin.access(&mut moved).await.unwrap(),
        Flow::Continue
    ));
    assert_eq!(moved.response.headers[CACHE_STATUS], "Miss");
    assert_eq!(
        moved.response.headers[CACHE_KEY],
        miss.response.headers[CACHE_KEY]
    );

    for directive in ["max-age=-1", "min-fresh=30", "max-stale=-30"] {
        let mut refresh = request(b"GET /data HTTP/1.1");
        refresh
            .upstream
            .headers
            .insert(header::CACHE_CONTROL, HeaderValue::from_static(directive));
        assert!(matches!(
            plugin.access(&mut refresh).await.unwrap(),
            Flow::Continue
        ));
        assert_eq!(refresh.response.headers[CACHE_STATUS], "Refresh");
    }

    for directive in ["no-cache", "no-store"] {
        let mut bypass = request(b"GET /data HTTP/1.1");
        bypass
            .upstream
            .headers
            .insert(header::CACHE_CONTROL, HeaderValue::from_static(directive));
        assert!(matches!(
            plugin.access(&mut bypass).await.unwrap(),
            Flow::Continue
        ));
        assert_eq!(bypass.response.headers[CACHE_STATUS], "Bypass");
        assert!(!bypass.response.headers.contains_key(CACHE_KEY));
    }
}

#[tokio::test]
async fn ineligible_and_oversized_responses_do_not_populate_cache() {
    let plugin = plugin(json!({"strategy": "memory", "cache_control": true}));
    for cc in [
        "no-store,max-age=20",
        "private,max-age=20",
        "private  , max-age=20",
        "no-cache,max-age=20",
        "max-age=0",
        "",
    ] {
        let mut bypass = request(b"GET /data HTTP/1.1");
        plugin.access(&mut bypass).await.unwrap();
        response(&mut bypass, cc);
        plugin.header_filter(&mut bypass).unwrap();
        assert_eq!(bypass.response.headers[CACHE_STATUS], "Bypass");
        assert!(!bypass.filter_response_body);
    }

    let mut large = request(b"GET /data HTTP/1.1");
    plugin.access(&mut large).await.unwrap();
    response(&mut large, "max-age=20");
    plugin.header_filter(&mut large).unwrap();
    plugin
        .body_filter(&mut large, &vec![0; MAX_BODY], false)
        .unwrap();
    plugin.body_filter(&mut large, b"x", true).unwrap();
    assert!(!large.filter_response_body);
    let mut next = request(b"GET /data HTTP/1.1");
    assert!(matches!(
        plugin.access(&mut next).await.unwrap(),
        Flow::Continue
    ));
    assert_eq!(next.response.headers[CACHE_STATUS], "Miss");
}

#[tokio::test]
async fn cache_entries_are_partitioned_by_authenticated_identity() {
    let plugin = plugin(json!({"strategy": "memory"}));
    let credential = |id: &str| {
        let mut ctx = request(b"GET /data HTTP/1.1");
        ctx.client.authenticate(
            None,
            Some(Credential {
                id: id.into(),
                consumer_id: None,
            }),
        );
        ctx
    };
    let oidc = |subject: &str, group: &str| {
        let mut ctx = credential(&format!("https://issuer.test|{subject}"));
        ctx.shared.insert(OidcIdentity {
            claims: json!({"sub": subject}),
            scopes: vec!["read".into()],
            method: "bearer",
        });
        ctx.shared.insert(AuthenticatedGroups(vec![group.into()]));
        ctx
    };
    let oauth2 = |user: &str, scope: &str| {
        let mut ctx = request(b"GET /data HTTP/1.1");
        ctx.client.authenticate(
            Some(Consumer {
                id: "consumer".into(),
                username: None,
                custom_id: None,
            }),
            Some(Credential {
                id: "app".into(),
                consumer_id: Some("consumer".into()),
            }),
        );
        ctx.shared.insert(OAuth2Identity {
            user: Some(user.into()),
            scope: Some(scope.into()),
        });
        ctx
    };

    for (mut first, mut same, variants) in [
        (
            oidc("alice", "staff"),
            oidc("alice", "staff"),
            [oidc("bob", "staff"), oidc("alice", "guests")],
        ),
        (
            oauth2("alice", "read"),
            oauth2("alice", "read"),
            [oauth2("bob", "read"), oauth2("alice", "write")],
        ),
        (
            credential("ldap-user-one"),
            credential("ldap-user-one"),
            [credential("ldap-user-two"), request(b"GET /data HTTP/1.1")],
        ),
    ] {
        assert!(matches!(
            plugin.access(&mut first).await.unwrap(),
            Flow::Continue
        ));
        response(&mut first, "");
        plugin.header_filter(&mut first).unwrap();
        plugin.body_filter(&mut first, b"alice", true).unwrap();

        let Flow::Exit(cached) = plugin.access(&mut same).await.unwrap() else {
            panic!("expected a hit for the same identity");
        };
        assert_eq!(cached.body, LocalBody::Bytes(Bytes::from_static(b"alice")));
        for mut different in variants {
            assert!(matches!(
                plugin.access(&mut different).await.unwrap(),
                Flow::Continue
            ));
            assert_eq!(different.response.headers[CACHE_STATUS], "Miss");
        }
    }

    for mut unidentified in [oidc("", "staff"), credential("")] {
        assert!(matches!(
            plugin.access(&mut unidentified).await.unwrap(),
            Flow::Continue
        ));
        assert_eq!(unidentified.response.headers[CACHE_STATUS], "Bypass");
    }
}

#[tokio::test]
async fn authorization_requires_explicit_shared_caching() {
    for cache_control in [false, true] {
        for (cc, cacheable) in [
            ("max-age=20", false),
            ("example=\"one, public, two\", max-age=20", false),
            ("public, private, max-age=20", false),
            ("s-maxage=invalid, max-age=20", false),
            ("public, s-maxage=0", false),
            ("Public, max-age=20", true),
            ("s-maxage=20", true),
            ("must-revalidate, max-age=20", true),
        ] {
            let plugin = plugin(json!({"strategy": "memory", "cache_control": cache_control}));
            let authorized = || {
                let mut ctx = request(b"GET /data HTTP/1.1");
                // Auth plugins may clear the header before proxy-cache runs.
                ctx.request.headers.insert(
                    header::AUTHORIZATION,
                    HeaderValue::from_static("Bearer fixture"),
                );
                ctx.client.authenticate(
                    None,
                    Some(Credential {
                        id: "key".into(),
                        consumer_id: None,
                    }),
                );
                ctx
            };
            let mut anonymous = request(b"GET /data HTTP/1.1");
            plugin.access(&mut anonymous).await.unwrap();
            response(&mut anonymous, "max-age=20");
            plugin.header_filter(&mut anonymous).unwrap();
            plugin
                .body_filter(&mut anonymous, b"anonymous", true)
                .unwrap();

            let mut first = authorized();
            assert!(matches!(
                plugin.access(&mut first).await.unwrap(),
                Flow::Continue
            ));
            response(&mut first, cc);
            plugin.header_filter(&mut first).unwrap();
            assert_eq!(first.filter_response_body, cacheable, "{cc}");
            plugin.body_filter(&mut first, b"authorized", true).unwrap();
            let result = plugin.access(&mut authorized()).await.unwrap();
            assert_eq!(matches!(&result, Flow::Exit(_)), cacheable, "{cc}");
            if let Flow::Exit(cached) = result {
                assert_eq!(
                    cached.body,
                    LocalBody::Bytes(Bytes::from_static(b"authorized"))
                );
            }
        }
    }
}

#[tokio::test]
async fn set_cookie_is_never_replayed_and_needs_opt_in_to_cache() {
    for allowed in [false, true] {
        let plugin = plugin(json!({"strategy": "memory", "cache_set_cookie": allowed}));
        let mut first = request(b"GET /data HTTP/1.1");
        plugin.access(&mut first).await.unwrap();
        response(&mut first, "public, max-age=20");
        for cookie in ["session=fixture", "preference=light"] {
            first
                .response
                .headers
                .append(header::SET_COOKIE, HeaderValue::from_static(cookie));
        }
        plugin.header_filter(&mut first).unwrap();
        let sent = first.response.headers.get_all(header::SET_COOKIE);
        assert_eq!(sent.iter().count(), 2);
        assert_eq!(first.filter_response_body, allowed);
        plugin.body_filter(&mut first, b"stored", true).unwrap();

        let next = plugin
            .access(&mut request(b"GET /data HTTP/1.1"))
            .await
            .unwrap();
        assert_eq!(matches!(&next, Flow::Exit(_)), allowed);
        if let Flow::Exit(cached) = next {
            assert!(!cached.headers.contains_key(header::SET_COOKIE));
        }
    }
}

#[tokio::test]
async fn relaxed_authorization_policy_still_needs_a_verified_credential() {
    let relaxed = plugin(json!({"strategy": "memory", "respect_authorization": false}));
    let strict = ProxyCache {
        config: Config::read(&json!({"strategy": "memory"}), DefaultsProfile::Kyorux).unwrap(),
        cache: relaxed.cache.clone(),
    };
    for name in [header::AUTHORIZATION, header::PROXY_AUTHORIZATION] {
        let unverified = || {
            let mut ctx = request(b"GET /data HTTP/1.1");
            ctx.upstream
                .headers
                .insert(name.clone(), HeaderValue::from_static("Bearer fixture"));
            ctx
        };
        let authorized = || {
            let mut ctx = unverified();
            ctx.client.authenticate(
                None,
                Some(Credential {
                    id: name.as_str().into(),
                    consumer_id: None,
                }),
            );
            ctx
        };
        for plugin in [&relaxed, &strict] {
            let mut ctx = unverified();
            assert!(matches!(
                plugin.access(&mut ctx).await.unwrap(),
                Flow::Continue
            ));
            assert_eq!(ctx.response.headers[CACHE_STATUS], "Bypass");
        }

        let mut first = authorized();
        relaxed.access(&mut first).await.unwrap();
        response(&mut first, "");
        relaxed.header_filter(&mut first).unwrap();
        relaxed.body_filter(&mut first, b"relaxed", true).unwrap();
        assert!(matches!(
            relaxed.access(&mut authorized()).await.unwrap(),
            Flow::Exit(_)
        ));

        let mut ctx = authorized();
        assert!(matches!(
            strict.access(&mut ctx).await.unwrap(),
            Flow::Continue
        ));
        response(&mut ctx, "");
        strict.header_filter(&mut ctx).unwrap();
        assert!(!ctx.filter_response_body);
    }
}

#[test]
fn memory_store_enforces_lru_and_expiry_across_namespaces() {
    let cache = Cache::new(1024);
    let now = Instant::now();
    let first = ("kong_db_cache", None, [0; 32], [0; 32]);
    let second = ("kong_db_cache", None, [1; 32], [1; 32]);
    let third = ("kong_db_cache_miss", None, [0; 32], [0; 32]);
    let entry = || Response {
        status: StatusCode::OK,
        headers: HeaderMap::new(),
        names: HashMap::new(),
        request_body: None,
        body: Bytes::new(),
        timestamp: 0,
        ttl: 30.0,
        vary: HashMap::new(),
    };
    cache.store(first.clone(), entry(), 0, f64::MAX, now);
    assert!(cache.get(&first, now).is_none());
    cache.store(first.clone(), entry(), 0, 30.0, now);
    cache.store(second.clone(), entry(), 0, 0.0, now);
    assert!(cache.get(&first, now).is_some());
    cache.store(third.clone(), entry(), 0, 0.0, now);
    assert!(cache.get(&second, now).is_none());
    assert!(cache.get(&first, now + Duration::from_secs(30)).is_none());
    assert!(cache.get(&third, now + Duration::from_secs(30)).is_some());
}

#[tokio::test]
async fn storage_partitions_hosts_and_unambiguous_query_fields() {
    // Rust-only: the diagnostic key remains compatible with Kong.
    let plugin = plugin(json!({"strategy": "memory"}));
    let mut miss = request(b"GET /data?a=1&b=2 HTTP/1.1");
    assert!(matches!(
        plugin.access(&mut miss).await.unwrap(),
        Flow::Continue
    ));
    response(&mut miss, "");
    plugin.header_filter(&mut miss).unwrap();
    plugin.body_filter(&mut miss, b"original", true).unwrap();
    let mut same = request(b"GET /data?a=1&b=2 HTTP/1.1");
    assert!(matches!(
        plugin.access(&mut same).await.unwrap(),
        Flow::Exit(_)
    ));
    let mut other_host = request(b"GET /data?a=1&b=2 HTTP/1.1");
    other_host.request.host = "other.test".into();
    assert!(matches!(
        plugin.access(&mut other_host).await.unwrap(),
        Flow::Continue
    ));
    let mut other_query = request(b"GET /data?a=1%3Ab%3D2 HTTP/1.1");
    assert!(matches!(
        plugin.access(&mut other_query).await.unwrap(),
        Flow::Continue
    ));
}

#[tokio::test]
async fn response_vary_tracks_unconfigured_fields_from_both_response_heads() {
    let plugin = plugin(json!({"strategy": "memory"}));
    let request_variant = |encoding: &'static str, origin: Option<&'static str>| {
        let mut ctx = request(b"GET /data HTTP/1.1");
        ctx.upstream
            .headers
            .insert(header::ACCEPT_ENCODING, HeaderValue::from_static(encoding));
        if let Some(origin) = origin {
            ctx.upstream
                .headers
                .insert(header::ORIGIN, HeaderValue::from_static(origin));
        }
        ctx
    };
    for (encoding, origin, status, body) in [
        ("gzip", None, "Miss", b"gzip".as_slice()),
        ("gzip", None, "Hit", b"gzip"),
        ("br", None, "Refresh", b"brotli"),
        ("br", None, "Hit", b"brotli"),
        ("br", Some(""), "Refresh", b"empty origin"),
        ("br", Some(""), "Hit", b"empty origin"),
        (
            "br",
            Some("https://example.test"),
            "Refresh",
            b"other origin",
        ),
        ("br", Some("https://example.test"), "Hit", b"other origin"),
        (
            "BR",
            Some("https://example.test"),
            "Refresh",
            b"different case",
        ),
    ] {
        let mut ctx = request_variant(encoding, origin);
        let flow = plugin.access(&mut ctx).await.unwrap();
        if status == "Hit" {
            let Flow::Exit(cached) = flow else {
                panic!("expected cached response")
            };
            assert_eq!(cached.headers[CACHE_STATUS], status);
            let LocalBody::Bytes(cached_body) = cached.body else {
                panic!("expected cached bytes")
            };
            assert_eq!(cached_body.as_ref(), body);
        } else {
            assert!(matches!(flow, Flow::Continue));
            assert_eq!(ctx.response.headers[CACHE_STATUS], status);
            response(&mut ctx, "");
            ctx.service_response_headers
                .append(header::VARY, HeaderValue::from_static("Accept-Encoding"));
            plugin.header_filter(&mut ctx).unwrap();
            ctx.response
                .headers
                .append(header::VARY, HeaderValue::from_static("Origin, origin"));
            plugin.after_header_filter(&mut ctx);
            plugin.body_filter(&mut ctx, body, true).unwrap();
        }
    }
}

#[tokio::test]
async fn response_vary_compares_repeated_values_in_order() {
    let plugin = plugin(json!({"strategy": "memory"}));
    let request_variant = |values: &[&'static str]| {
        let mut ctx = request(b"GET /data HTTP/1.1");
        for value in values {
            ctx.upstream
                .headers
                .append(header::ACCEPT_ENCODING, HeaderValue::from_static(value));
        }
        ctx
    };
    let mut miss = request_variant(&["gzip", "br"]);
    plugin.access(&mut miss).await.unwrap();
    response(&mut miss, "");
    miss.response
        .headers
        .append(header::VARY, HeaderValue::from_static("Accept-Encoding"));
    plugin.header_filter(&mut miss).unwrap();
    plugin.body_filter(&mut miss, b"original", true).unwrap();
    let mut same = request_variant(&["gzip", "br"]);
    assert!(matches!(
        plugin.access(&mut same).await.unwrap(),
        Flow::Exit(_)
    ));
    for values in [&["br", "gzip"][..], &["gzip, br"][..]] {
        let mut different = request_variant(values);
        assert!(matches!(
            plugin.access(&mut different).await.unwrap(),
            Flow::Continue
        ));
        assert_eq!(different.response.headers[CACHE_STATUS], "Refresh");
    }
}

#[tokio::test]
async fn response_vary_skips_unmatchable_fields_even_if_removed_by_filters() {
    for vary in ["*", "invalid field", "X-Forwarded-For", "X-Real-IP"] {
        for late in [false, true] {
            let plugin = plugin(json!({"strategy": "memory"}));
            let mut miss = request(b"GET /data HTTP/1.1");
            plugin.access(&mut miss).await.unwrap();
            response(&mut miss, "");
            if late {
                plugin.header_filter(&mut miss).unwrap();
                miss.response
                    .headers
                    .append(header::VARY, HeaderValue::from_static(vary));
                plugin.after_header_filter(&mut miss);
            } else {
                miss.service_response_headers
                    .append(header::VARY, HeaderValue::from_static(vary));
                plugin.header_filter(&mut miss).unwrap();
            }
            assert_eq!(miss.response.headers[CACHE_STATUS], "Bypass");
            plugin.body_filter(&mut miss, b"original", true).unwrap();
            let mut same = request(b"GET /data HTTP/1.1");
            assert!(matches!(
                plugin.access(&mut same).await.unwrap(),
                Flow::Continue
            ));
            assert_eq!(same.response.headers[CACHE_STATUS], "Miss");
        }
    }
}

#[tokio::test]
async fn response_vary_skips_fields_added_after_cache_lookup() {
    let plugin = plugin(json!({"strategy": "memory"}));
    let mut miss = request(b"GET /data HTTP/1.1");
    plugin.access(&mut miss).await.unwrap();
    miss.upstream
        .headers
        .insert("x-late", HeaderValue::from_static("value"));
    response(&mut miss, "");
    miss.response
        .headers
        .append(header::VARY, HeaderValue::from_static("X-Late"));
    plugin.header_filter(&mut miss).unwrap();
    assert_eq!(miss.response.headers[CACHE_STATUS], "Bypass");
    plugin.body_filter(&mut miss, b"original", true).unwrap();
    let mut same = request(b"GET /data HTTP/1.1");
    same.upstream
        .headers
        .insert("x-late", HeaderValue::from_static("value"));
    assert!(matches!(
        plugin.access(&mut same).await.unwrap(),
        Flow::Continue
    ));
    assert_eq!(same.response.headers[CACHE_STATUS], "Miss");
}

#[tokio::test]
async fn externally_authenticated_cache_is_distinct_from_anonymous_consumer() {
    let plugin = plugin(json!({"strategy": "memory"}));
    let consumer = Consumer {
        id: "shared-consumer".into(),
        username: None,
        custom_id: None,
    };
    let mut authenticated = request(b"GET /data HTTP/1.1");
    authenticated.client.authenticate_external(consumer.clone());
    plugin.access(&mut authenticated).await.unwrap();
    response(&mut authenticated, "");
    plugin.header_filter(&mut authenticated).unwrap();
    plugin
        .body_filter(&mut authenticated, b"private", true)
        .unwrap();

    let mut anonymous = request(b"GET /data HTTP/1.1");
    anonymous.client.authenticate(Some(consumer.clone()), None);
    assert!(matches!(
        plugin.access(&mut anonymous).await.unwrap(),
        Flow::Continue
    ));
    assert_eq!(anonymous.response.headers[CACHE_STATUS], "Miss");

    let mut verified = request(b"GET /data HTTP/1.1");
    verified.client.authenticate_external(consumer);
    assert!(matches!(
        plugin.access(&mut verified).await.unwrap(),
        Flow::Exit(_)
    ));
}

#[test]
fn admin_purge_removes_every_storage_variant_only_in_selected_dictionaries() {
    let cache = Cache::default();
    let now = Instant::now();
    let digest = [1; 32];
    let selected = HashSet::from(["kong"]);
    let other = ("kong_db_cache", None, [0; 32], digest);
    let expired = ("kong", None, [0; 32], [2; 32]);
    let store = |key, ttl| {
        cache.store(
            key,
            Response {
                status: StatusCode::OK,
                headers: HeaderMap::new(),
                names: HashMap::new(),
                request_body: None,
                body: Bytes::new(),
                timestamp: 0,
                ttl,
                vary: HashMap::new(),
            },
            0,
            ttl,
            now,
        );
    };
    store(other.clone(), 0.0);
    store(expired, 0.000000001);
    for i in 0..64 {
        store(("kong", None, [i; 32], digest), 0.0);
    }
    assert!(cache.inspect("kong", &[2; 32]).is_none());
    assert!(!cache.purge(&selected, Some([2; 32])));
    assert!(cache.purge(&selected, Some(digest)));
    assert!(cache.inspect("kong", &digest).is_none());
    assert!(cache.get(&other, now).is_some());
    store(("kong", None, [0; 32], digest), 0.0);
    assert!(cache.purge(&selected, None));
    assert!(cache.inspect("kong", &digest).is_none());
    assert!(cache.get(&other, now).is_some());
}
