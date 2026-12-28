//! Vectors from spec/03-plugins/{15-response-transformer,19-hmac-auth,44-standard-webhooks}.
use super::*;
use bytes::Bytes;
use http::{HeaderMap, Method, StatusCode};
use kyorux_pdk::{
    Flow, HttpCtx, LocalBody, MemoryStore, PluginInstance, PluginScope, RequestInfo, SharedDicts,
};
use serde_json::{Value, json};

fn context() -> HttpCtx {
    let mut store = MemoryStore::new();
    store.insert(
        "consumers",
        json!({"id":"u","username":"alice"}),
        &["username"],
    );
    store.insert(
        "hmacauth_credentials",
        json!({"id":"k","username":"client","secret":"secret","consumer":{"id":"u"}}),
        &["username"],
    );
    let mut ctx = HttpCtx::new(
        RequestInfo {
            method: Method::POST,
            scheme: "http".into(),
            host: "example.test".into(),
            path: "/raw%2F".into(),
            raw_query: Some("a=1&a=2".into()),
            headers: HeaderMap::new(),
            client_ip: "127.0.0.1".parse().unwrap(),
        },
        Arc::new(store),
        Arc::new(SharedDicts::new()),
    );
    ctx.request_line = "POST /raw%2F?a=1&a=2 HTTP/1.0".into();
    ctx
}

fn plugin(factory: impl PluginFactory, config: Value) -> Arc<dyn PluginInstance> {
    factory.build(&config, PluginScope::default()).unwrap()
}

fn signed(algorithm: &str, names: &str, signature: &str) -> HttpCtx {
    let mut ctx = context();
    ctx.upstream.headers.insert(
        "date",
        HeaderValue::from_static("Tue, 15 Nov 1994 08:12:31 GMT"),
    );
    let auth = format!(
        r#"Hmac username="client",algorithm="{algorithm}",headers="{names}",signature="{signature}""#
    );
    ctx.upstream
        .headers
        .insert("proxy-authorization", auth.parse().unwrap());
    ctx
}

fn hmac(config: Value) -> Arc<dyn PluginInstance> {
    plugin(
        hmac_auth::HmacAuthFactory::new(DefaultsProfile::Kyorux),
        config,
    )
}

async fn rejected(plugin: &dyn PluginInstance, ctx: &mut HttpCtx, message: &str) {
    let Flow::Exit(response) = plugin.access(ctx).await.unwrap() else {
        panic!("expected a challenge")
    };
    assert_eq!(response.status, StatusCode::UNAUTHORIZED);
    assert_eq!(response.headers["www-authenticate"], "hmac");
    assert_eq!(response.body, LocalBody::Error(Some(message.into())));
}

#[tokio::test]
async fn hmac_signs_exact_target_and_version_with_profile_defaults() {
    let config = json!({"clock_skew":4102444800u64});
    let secure = hmac(config.clone());
    assert!(!secure.needs_request_body());
    for (algorithm, names, sig) in [
        (
            "hmac-sha256",
            "date request-line",
            "lSv2sMpHqsi6jCo1KMbYV17ubhhD4wzMOzel7TvfsXI=",
        ),
        (
            "hmac-sha384",
            "date @request-target",
            "JBDjbYG6Mw5c46N3zlD7g1xlggbybuGUwZXoDv83TGDFaGvJGDRKQVHpmKUEP3ws",
        ),
        (
            "hmac-sha512",
            "date @request-target",
            "x6I1c1kKq5NXGsrMYFz8M4kmzlL/v+pMcsx0D94fFj36oAMZDDWch27AzhwZPT+L1JcQ49N6AahsEReq2jNb6g==",
        ),
    ] {
        let mut ctx = signed(algorithm, names, sig);
        ctx.upstream
            .headers
            .insert("authorization", HeaderValue::from_static("other"));
        assert!(matches!(
            secure.access(&mut ctx).await.unwrap(),
            Flow::Continue
        ));
        assert_eq!(ctx.client.credential().unwrap().id, "k");
        assert_eq!(ctx.upstream.headers["x-credential-identifier"], "client");
        assert_eq!(ctx.upstream.headers["authorization"], "other");
        assert!(!ctx.upstream.headers.contains_key("proxy-authorization"));
    }
    let kong = plugin(
        hmac_auth::HmacAuthFactory::new(DefaultsProfile::Kong),
        config,
    );
    for (names, sig) in [
        ("date request-line", "OtJzZvietxakOM3N496eFBEQ+o8="),
        ("date", "Ofr+2iFiS3ZsJQjIU0kpvph+9zg="),
    ] {
        let mut ctx = signed("hmac-sha1", names, sig);
        assert!(matches!(
            kong.access(&mut ctx).await.unwrap(),
            Flow::Continue
        ));
        assert!(ctx.upstream.headers.contains_key("proxy-authorization"));
        rejected(
            &*secure,
            &mut signed("hmac-sha1", names, sig),
            "HMAC signature cannot be verified",
        )
        .await;
    }
}

#[tokio::test]
async fn hmac_validates_signed_dates_headers_body_and_anonymous_fallback() {
    let fresh = || {
        signed(
            "hmac-sha256",
            "date request-line",
            "lSv2sMpHqsi6jCo1KMbYV17ubhhD4wzMOzel7TvfsXI=",
        )
    };
    let plugin = hmac(json!({"clock_skew":4102444800u64,"validate_request_body":true}));
    assert!(plugin.needs_request_body());
    let mut empty = fresh();
    empty.upstream.load_body(Bytes::new());
    assert!(matches!(
        plugin.access(&mut empty).await.unwrap(),
        Flow::Continue
    ));
    let mut body = fresh();
    body.upstream.load_body("hello".into());
    rejected(&*plugin, &mut body, "HMAC signature does not match").await;
    let mut body = fresh();
    body.upstream.load_body("hello".into());
    body.upstream.headers.insert(
        "digest",
        HeaderValue::from_static("SHA-256=LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ="),
    );
    assert!(matches!(
        plugin.access(&mut body).await.unwrap(),
        Flow::Continue
    ));
    let mut invalid = fresh();
    invalid
        .upstream
        .headers
        .insert("x-date", invalid.upstream.headers["date"].clone());
    invalid
        .upstream
        .headers
        .insert("date", HeaderValue::from_static("invalid"));
    let bad_date = "HMAC signature cannot be verified, a valid date or x-date header is required for HMAC Authentication";
    rejected(&*plugin, &mut invalid, bad_date).await;
    rejected(&*hmac(json!({})), &mut fresh(), bad_date).await;
    let mut tampered = fresh();
    tampered.request_line = "POST /raw%2F?a=2&a=1 HTTP/1.0".into();
    tampered.upstream.load_body(Bytes::new());
    rejected(&*plugin, &mut tampered, "HMAC signature does not match").await;
    let required = hmac(json!({"clock_skew":4102444800u64,"enforce_headers":["digest"]}));
    rejected(
        &*required,
        &mut fresh(),
        "HMAC signature cannot be verified",
    )
    .await;
    let mut anonymous = context();
    let fallback = hmac(json!({"anonymous":"alice"}));
    assert!(matches!(
        fallback.access(&mut anonymous).await.unwrap(),
        Flow::Continue
    ));
    assert_eq!(anonymous.upstream.headers["x-anonymous-consumer"], "true");
    assert!(anonymous.client.credential().is_none());
}

#[test]
fn auth_schema_errors_follow_lua() {
    let errors = hmac_auth::HmacAuthFactory::new(DefaultsProfile::Kyorux)
        .build(
            &json!({"algorithms":["sha1024"],"clock_skew":0}),
            PluginScope::default(),
        )
        .err()
        .unwrap();
    assert_eq!(errors[0].message, "value must be greater than 0");
    assert_eq!(
        errors[1].message,
        "expected one of: hmac-sha1, hmac-sha256, hmac-sha384, hmac-sha512"
    );
    for (config, message) in [
        (json!({}), "required field missing"),
        (json!({"secret_v1":123}), "expected a string"),
        (
            json!({"secret_v1":"abc","tolerance_second":null}),
            "required field missing",
        ),
        (
            json!({"secret_v1":"abc","tolerance_second":5.67}),
            "expected an integer",
        ),
        (
            json!({"secret_v1":"abc","tolerance_second":-1}),
            "value must be greater than -1",
        ),
    ] {
        let errors = standard_webhooks::StandardWebhooksFactory
            .build(&config, PluginScope::default())
            .err()
            .unwrap();
        assert_eq!(errors[0].message, message);
    }
}

#[tokio::test]
async fn webhooks_require_all_three_headers_nonempty_body_and_exact_signature() {
    let plugin = plugin(
        standard_webhooks::StandardWebhooksFactory,
        json!({"secret_v1":"client-secret"}),
    );
    assert!(plugin.needs_request_body());
    for (ts, payload, ok) in [
        ("4102444800", "hello", true),
        ("04102444800", "hello", true),
        ("4102444800", "changed", false),
        ("4102444800", "", false),
        ("1", "hello", false),
        ("invalid", "hello", false),
    ] {
        let mut ctx = context();
        ctx.upstream.load_body(payload.into());
        ctx.upstream
            .headers
            .insert("webhook-id", HeaderValue::from_static("event"));
        ctx.upstream
            .headers
            .insert("webhook-timestamp", HeaderValue::from_static(ts));
        ctx.upstream.headers.append(
            "webhook-signature",
            HeaderValue::from_static("v1,0ef+keatAFF7ygea515ZBVHtUDmge/zSAaFFfgSDHuw="),
        );
        ctx.upstream
            .headers
            .append("webhook-signature", HeaderValue::from_static("wrong"));
        match plugin.access(&mut ctx).await.unwrap() {
            Flow::Continue => assert!(ok),
            Flow::Exit(r) => {
                assert!(!ok);
                assert_eq!(r.status, StatusCode::BAD_REQUEST);
            }
        }
    }
}

#[test]
fn response_transformer_casts_by_position_preserves_arrays_and_handles_false() {
    let plugin = plugin(
        response_transformer::ResponseTransformerFactory,
        json!({
            "remove":{"json":["drop"]},
            "rename":{"json":["a:b","same:same"],"headers":["X-A:X-B"]},
            "replace":{"json":["n:-1","b:true"],"json_types":["number","boolean"]},
            "add":{"json":["quoted:\"v1\"","b:value:3","invalid:not-a-number","nil:ignored"],"json_types":["string","string","number"]},
            "append":{"json":["items:true","b:false","n:2"],"json_types":["boolean","boolean","number"],"headers":["X-B:third"]}
        }),
    );
    let mut ctx = context();
    let h = &mut ctx.response.headers;
    h.insert(
        "content-type",
        HeaderValue::from_static("text/html, Application/Problem+JSON; charset=utf-8"),
    );
    h.insert("content-length", HeaderValue::from_static("42"));
    h.append("x-a", HeaderValue::from_static("first"));
    h.append("x-a", HeaderValue::from_static("second"));
    plugin.header_filter(&mut ctx).unwrap();
    assert!(!ctx.response.headers.contains_key("content-length"));
    assert_eq!(ctx.response.headers.get_all("x-b").iter().count(), 3);
    assert!(
        !ctx.response_body
            .begin(r#"{"drop":0,"a":false,"same":1,"#.into(), false)
    );
    assert!(
        ctx.response_body
            .begin(r#""n":10,"nil":null,"items":[],"empty":[]}"#.into(), true)
    );
    let raw = ctx.response_body.get_raw_body().unwrap().clone();
    plugin.body_filter(&mut ctx, &raw, true).unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&ctx.response_body.finish(true).unwrap()).unwrap(),
        json!({"quoted":"\"v1\"","b":["value:3",false],"items":[true],"empty":[],"nil":null,"n":[2]})
    );
}

#[test]
fn response_transformer_bypasses_non_json_and_keeps_malformed_and_compressed_bytes() {
    let plugin = plugin(
        response_transformer::ResponseTransformerFactory,
        json!({"add":{"json":["ok:yes"]}}),
    );
    let mut ctx = context();
    ctx.response
        .headers
        .insert("content-type", HeaderValue::from_static("text/plain"));
    plugin.header_filter(&mut ctx).unwrap();
    assert!(!ctx.response_body.enabled());
    for raw in [
        b"{oops".as_slice(),
        b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03\xab\xae\x05\x00C\xbf\xa6\xa3\x02\x00\x00\x00",
    ] {
        let mut ctx = context();
        ctx.response
            .headers
            .insert("content-type", HeaderValue::from_static("application/json"));
        if raw[0] == 31 {
            ctx.response
                .headers
                .insert("content-encoding", HeaderValue::from_static("gzip"));
        }
        plugin.header_filter(&mut ctx).unwrap();
        assert!(ctx.response_body.begin(Bytes::from_static(raw), true));
        plugin.body_filter(&mut ctx, raw, true).unwrap();
        assert_eq!(ctx.response_body.finish(true).unwrap(), raw);
    }
    let errors = response_transformer::ResponseTransformerFactory
        .build(
            &json!({"append":{"json_types":["array"]}, "rename":{"json_types":[]}}),
            PluginScope::default(),
        )
        .err()
        .unwrap();
    assert_eq!(errors[0].path, "config.rename.json_types");
    assert_eq!(errors[1].path, "config.append.json_types[0]");
}
