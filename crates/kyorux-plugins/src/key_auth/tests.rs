//! Behaviour vectors from kyorux-gateway
//! `spec/03-plugins/09-key-auth/02-access_spec.lua` and handler.lua.

use std::sync::Arc;

use http::{HeaderMap, Method};
use kyorux_pdk::{
    DefaultsProfile, Flow, HttpCtx, LocalBody, MemoryStore, PluginFactory, PluginInstance,
    PluginScope, RequestInfo, SharedDicts,
};
use serde_json::{Value, json};

use super::KeyAuthFactory;

fn store() -> Arc<MemoryStore> {
    let mut s = MemoryStore::new();
    s.insert(
        "consumers",
        json!({"id": "u1", "username": "bob", "custom_id": "c-bob"}),
        &["username"],
    );
    s.insert(
        "consumers",
        json!({"id": "anon", "username": "anonymous"}),
        &["username"],
    );
    s.insert(
        "keyauth_credentials",
        json!({"id": "k1", "key": "kong", "consumer": {"id": "u1"}}),
        &["key"],
    );
    Arc::new(s)
}

fn plugin(config: Value, profile: DefaultsProfile) -> Arc<dyn PluginInstance> {
    KeyAuthFactory::new(profile)
        .build(&config, PluginScope::default())
        .unwrap_or_else(|e| panic!("config errors: {e:?}"))
}

fn ctx(method: Method, query: Option<&str>, headers: &[(&str, &str)]) -> HttpCtx {
    let mut h = HeaderMap::new();
    for (k, v) in headers {
        h.append(
            http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
            v.parse().unwrap(),
        );
    }
    let req = RequestInfo {
        method,
        scheme: "http".into(),
        host: "example.com".into(),
        path: "/request".into(),
        raw_query: query.map(Into::into),
        headers: h,
        client_ip: "127.0.0.1".parse().unwrap(),
    };
    HttpCtx::new(req, store(), Arc::new(SharedDicts::new()))
}

async fn run(p: &Arc<dyn PluginInstance>, c: &mut HttpCtx) -> Option<(u16, String)> {
    match p.access(c).await.unwrap() {
        Flow::Continue => None,
        Flow::Exit(res) => {
            let LocalBody::Error(msg) = &res.body else {
                panic!("expected an error body")
            };
            Some((res.status.as_u16(), msg.clone().unwrap_or_default()))
        }
    }
}

#[tokio::test]
async fn missing_key_is_401_with_www_authenticate() {
    let p = plugin(json!({}), DefaultsProfile::Kyorux);
    let mut c = ctx(Method::GET, None, &[]);
    let Flow::Exit(res) = p.access(&mut c).await.unwrap() else {
        panic!("expected exit")
    };
    assert_eq!(res.status, 401);
    assert_eq!(res.headers["www-authenticate"], "Key");
    assert_eq!(
        res.body,
        LocalBody::Error(Some("No API key found in request".into()))
    );
}

#[tokio::test]
async fn realm_is_added_to_www_authenticate() {
    let p = plugin(json!({"realm": "test-realm"}), DefaultsProfile::Kyorux);
    let mut c = ctx(Method::GET, None, &[]);
    let Flow::Exit(res) = p.access(&mut c).await.unwrap() else {
        panic!("expected exit")
    };
    assert_eq!(res.headers["www-authenticate"], "Key realm=\"test-realm\"");
}

#[tokio::test]
async fn invalid_and_empty_keys() {
    let p = plugin(json!({}), DefaultsProfile::Kyorux);
    let mut c = ctx(Method::GET, None, &[("apikey", "nope")]);
    assert_eq!(run(&p, &mut c).await, Some((401, "Unauthorized".into())));
    let mut c = ctx(Method::GET, None, &[("apikey", "")]);
    assert_eq!(
        run(&p, &mut c).await,
        Some((401, "No API key found in request".into()))
    );
}

#[tokio::test]
async fn valid_header_key_sets_consumer_headers_and_hides_by_default() {
    let p = plugin(json!({}), DefaultsProfile::Kyorux);
    let mut c = ctx(
        Method::GET,
        None,
        &[
            ("apikey", "kong"),
            ("x-anonymous-consumer", "true"),
            ("x_anonymous-consumer", "true"),
            ("x-consumer_username", "sample"),
            ("x_credential_identifier", "sample"),
        ],
    );
    assert_eq!(run(&p, &mut c).await, None);
    let up = &c.upstream.headers;
    assert_eq!(up["x-consumer-id"], "u1");
    assert_eq!(up["x-consumer-username"], "bob");
    assert_eq!(up["x-consumer-custom-id"], "c-bob");
    assert_eq!(up["x-credential-identifier"], "k1");
    assert!(up.get("x-anonymous-consumer").is_none());
    for name in [
        "x_anonymous-consumer",
        "x-consumer_username",
        "x_credential_identifier",
    ] {
        assert!(!up.contains_key(name), "{name}");
    }
    assert!(
        up.get("apikey").is_none(),
        "Kyorux hides credentials by default"
    );
    assert_eq!(c.client.consumer().unwrap().id, "u1");
}

#[tokio::test]
async fn query_key_only_with_kong_defaults() {
    let kyorux = plugin(json!({}), DefaultsProfile::Kyorux);
    let mut c = ctx(Method::GET, Some("apikey=kong"), &[]);
    assert_eq!(
        run(&kyorux, &mut c).await,
        Some((401, "No API key found in request".into()))
    );

    let kong = plugin(json!({}), DefaultsProfile::Kong);
    let mut c = ctx(Method::GET, Some("apikey=kong&x=1"), &[("apikey", "")]);
    // Header present but empty wins over the query (it is a string).
    assert_eq!(
        run(&kong, &mut c).await,
        Some((401, "No API key found in request".into()))
    );
    let mut c = ctx(Method::GET, Some("apikey=kong&x=1"), &[]);
    assert_eq!(run(&kong, &mut c).await, None);
    assert_eq!(
        c.upstream.raw_query.as_deref(),
        Some("apikey=kong&x=1"),
        "kong default keeps it"
    );
}

#[tokio::test]
async fn hide_credentials_strips_query_arg() {
    let p = plugin(json!({"key_in_query": true}), DefaultsProfile::Kyorux);
    let mut c = ctx(Method::GET, Some("a=1&apikey=kong&b=2"), &[]);
    assert_eq!(run(&p, &mut c).await, None);
    assert_eq!(c.upstream.raw_query.as_deref(), Some("a=1&b=2"));
}

#[tokio::test]
async fn duplicate_keys_are_rejected() {
    let p = plugin(json!({"key_in_query": true}), DefaultsProfile::Kyorux);
    let mut c = ctx(Method::GET, Some("apikey=kong&apikey=other"), &[]);
    assert_eq!(
        run(&p, &mut c).await,
        Some((401, "Duplicate API key found".into()))
    );
    let mut c = ctx(Method::GET, None, &[("apikey", "kong"), ("apikey", "kong")]);
    assert_eq!(
        run(&p, &mut c).await,
        Some((401, "Duplicate API key found".into()))
    );
}

#[tokio::test]
async fn valueless_query_arg_is_ignored() {
    let p = plugin(json!({"key_in_query": true}), DefaultsProfile::Kyorux);
    let mut c = ctx(Method::GET, Some("apikey"), &[]);
    assert_eq!(
        run(&p, &mut c).await,
        Some((401, "No API key found in request".into()))
    );
}

#[tokio::test]
async fn underscore_key_name_matches_hyphen_header() {
    let p = plugin(json!({"key_names": ["api_key"]}), DefaultsProfile::Kyorux);
    let mut c = ctx(Method::GET, None, &[("api-key", "kong")]);
    assert_eq!(run(&p, &mut c).await, None);
    assert!(!c.upstream.headers.contains_key("api-key"));
}

#[tokio::test]
async fn hiding_keys_includes_other_configured_names_and_anonymous_fallback() {
    let p = plugin(
        json!({"key_names":["api_key","other"],"anonymous":"anon"}),
        DefaultsProfile::Kyorux,
    );
    for value in ["kong", "invalid"] {
        let mut c = ctx(
            Method::GET,
            Some("other=value&keep=1"),
            &[("api_key", value), ("other", "value")],
        );
        assert_eq!(run(&p, &mut c).await, None);
        assert!(!c.upstream.headers.contains_key("other"));
        assert!(!c.upstream.headers.contains_key("api_key"));
        assert_eq!(c.upstream.raw_query.as_deref(), Some("keep=1"));
    }
}

#[tokio::test]
async fn preflight_skipped_only_when_disabled() {
    let p = plugin(json!({"run_on_preflight": false}), DefaultsProfile::Kyorux);
    let mut c = ctx(Method::OPTIONS, None, &[]);
    assert_eq!(run(&p, &mut c).await, None);
    let p = plugin(json!({}), DefaultsProfile::Kyorux);
    let mut c = ctx(Method::OPTIONS, None, &[]);
    assert!(run(&p, &mut c).await.is_some());
}

#[tokio::test]
async fn anonymous_consumer_by_id_or_username() {
    for anon in ["anon", "anonymous"] {
        let p = plugin(json!({"anonymous": anon}), DefaultsProfile::Kyorux);
        let mut c = ctx(Method::GET, None, &[]);
        assert_eq!(run(&p, &mut c).await, None);
        assert_eq!(c.upstream.headers["x-anonymous-consumer"], "true");
        assert_eq!(c.upstream.headers["x-consumer-id"], "anon");
        assert!(c.client.credential().is_none());
    }
    let p = plugin(json!({"anonymous": "ghost"}), DefaultsProfile::Kyorux);
    let mut c = ctx(Method::GET, None, &[]);
    assert_eq!(
        run(&p, &mut c).await,
        Some((
            500,
            "anonymous consumer ghost is configured but doesn't exist".into()
        ))
    );
}

#[test]
fn config_errors_are_reported_with_paths() {
    let errs = KeyAuthFactory::new(DefaultsProfile::Kyorux)
        .build(
            &json!({"key_names": ["bad name"], "key_in_body": 1, "foo": 1}),
            PluginScope::default(),
        )
        .err()
        .unwrap();
    let paths: Vec<_> = errs.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(
        paths,
        vec!["config.key_names[0]", "config.key_in_body", "config.foo"]
    );
}

#[test]
fn key_decoding_rejects_non_utf8_instead_of_substituting_a_character() {
    let mut request = ctx(Method::GET, Some("apikey=%FF"), &[]);
    request
        .request
        .headers
        .insert("apikey", http::HeaderValue::from_bytes(&[0xff]).unwrap());
    assert!(matches!(
        super::KeyAuth::header(&request, "apikey"),
        super::Found::Invalid
    ));
    assert!(matches!(
        super::KeyAuth::query(&request, "apikey"),
        super::Found::Invalid
    ));
}

#[tokio::test]
async fn body_keys_follow_header_and_query_for_each_configured_name() {
    let p = plugin(
        json!({"key_in_body":true, "key_in_query":true, "key_names":["apikey","alternate"]}),
        DefaultsProfile::Kyorux,
    );
    assert!(p.needs_request_body());
    for (query, header, body) in [
        (Some("apikey=wrong"), Some("kong"), "wrong"),
        (Some("apikey=kong"), None, "wrong"),
        (None, None, "kong"),
    ] {
        let mut headers = vec![
            ("content-type", "application/json; charset=utf-8"),
            ("alternate", "wrong"),
        ];
        if let Some(key) = header {
            headers.push(("apikey", key));
        }
        let mut c = ctx(Method::POST, query, &headers);
        c.upstream
            .load_body(json!({"apikey":body, "foo":"bar"}).to_string().into());
        assert_eq!(run(&p, &mut c).await, None);
        assert_eq!(c.get_raw_body(None).unwrap(), r#"{"foo":"bar"}"#);
        assert_eq!(c.upstream.headers["content-length"], "13");
        assert_eq!(
            c.upstream.headers["content-type"],
            "application/json; charset=utf-8"
        );
    }
    assert!(!plugin(json!({}), DefaultsProfile::Kyorux).needs_request_body());
}

#[tokio::test]
async fn duplicate_body_keys_and_unusable_bodies() {
    let p = plugin(json!({"key_in_body":true}), DefaultsProfile::Kyorux);
    for (mime, raw, message) in [
        (
            "application/json",
            r#"{"apikey":[]}"#,
            "Duplicate API key found",
        ),
        (
            "application/x-www-form-urlencoded",
            "apikey=kong&apikey=kong",
            "Duplicate API key found",
        ),
        (
            "application/x-www-form-urlencoded",
            "apikey=%FF",
            "Unauthorized",
        ),
        ("application/json", "{", "No API key found in request"),
        ("text/plain", "apikey=kong", "No API key found in request"),
    ] {
        let mut c = ctx(Method::POST, None, &[("Content-Type", mime)]);
        c.upstream.load_body(raw.into());
        assert_eq!(run(&p, &mut c).await, Some((401, message.into())));
    }
}

#[tokio::test]
async fn multipart_key_removal_keeps_binary_file_bytes() {
    let p = plugin(json!({"key_in_body":true}), DefaultsProfile::Kyorux);
    let mut c = ctx(
        Method::POST,
        None,
        &[("content-type", "multipart/form-data; boundary=abc")],
    );
    let raw = b"--abc\r\nContent-Disposition: form-data; name=\"apikey\"\r\n\r\nkong\r\n--abc\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.bin\"\r\n\r\n\xff\0\r\n--abc--\r\n";
    c.upstream.load_body(bytes::Bytes::from_static(raw));
    assert_eq!(run(&p, &mut c).await, None);
    assert_eq!(
        c.upstream.multipart_fields(None, None).await.unwrap(),
        [("file".into(), bytes::Bytes::from_static(b"\xff\0"))]
    );
}
