use http::{HeaderMap, Method, StatusCode};
use kyorux_pdk::{
    Consumer, Credential, HttpCtx, LogContext, LogDetails, LogFields, MemoryStore, RequestInfo,
    ResponseSource, RouteRef,
};
use serde_json::json;
use std::{sync::Arc, time::Duration};

#[test]
fn local_log_redacts_auth_and_preserves_flags_duplicates_and_identity() {
    let mut headers = HeaderMap::new();
    for (name, value) in [
        ("authorization", "secret"),
        ("proxy-authorization", "secret"),
        ("x-test", "one"),
        ("x-test", "two"),
    ] {
        headers.append(name, value.parse().unwrap());
    }
    let mut ctx = HttpCtx::new(
        RequestInfo {
            scheme: "https".into(),
            method: Method::GET,
            host: "example.test".into(),
            path: "/resource".into(),
            raw_query: Some("flag&a=1&a=2".into()),
            headers,
            client_ip: "127.0.0.1".parse().unwrap(),
        },
        Arc::new(MemoryStore::new()),
        Arc::default(),
    );
    ctx.client.authenticate(
        Some(Consumer {
            id: "user".into(),
            username: Some("alice".into()),
            custom_id: None,
        }),
        Some(Credential {
            id: "key".into(),
            consumer_id: None,
        }),
    );
    ctx.shared.insert(LogDetails {
        id: "id".into(),
        port: 8443,
        started_at: 1234,
        ..Default::default()
    });
    let log = LogContext {
        status: Some(StatusCode::UNAUTHORIZED),
        source: ResponseSource::Gateway,
        route: None,
        service: None,
        ingress_bytes: 12,
        egress_bytes: 34,
        request_time: Duration::from_secs(2),
        gateway_time: Duration::from_millis(100),
        upstream_time: None,
    };
    let record = log.serialize(&ctx);
    assert!(!record.to_string().contains("secret"));
    assert_eq!(
        record["request"]["url"],
        "https://example.test:8443/resource?flag&a=1&a=2"
    );
    assert_eq!(
        record["request"]["headers"],
        json!({"authorization":"REDACTED","proxy-authorization":"REDACTED","x-test":["one","two"]})
    );
    assert_eq!(
        record["request"]["querystring"],
        json!({"flag":true,"a":["1","2"]})
    );
    assert_eq!(record["response"]["status"], 401);
    assert_eq!(
        record["latencies"],
        json!({"request":2000,"kong":100,"proxy":-1,"receive":0})
    );
    assert_eq!(record["started_at"], 1234);
    assert_eq!(record["source"], "kong");
    assert_eq!(record["consumer"]["username"], "alice");
    assert_eq!(
        record["authenticated_entity"],
        json!({"id":"key","consumer_id":"user"})
    );
    assert!(record.get("tries").is_none());
    assert!(record.get("service").is_none());
}

#[test]
fn json_text_matches_the_value_with_entities_overrides_and_secrets() {
    let mut store = MemoryStore::new();
    store.insert(
        "routes",
        json!({"id": "r1", "name": "first", "tags": ["hidden-1"]}),
        &[],
    );
    store.insert("services", json!({"id": "s1", "host": "upstream"}), &[]);
    store.insert("consumers", json!({"id": "u1", "username": "ann"}), &[]);
    let mut ctx = HttpCtx::new(
        RequestInfo {
            scheme: "http".into(),
            method: Method::GET,
            host: "example.test".into(),
            path: "/".into(),
            raw_query: None,
            headers: HeaderMap::new(),
            client_ip: "127.0.0.1".parse().unwrap(),
        },
        Arc::new(store),
        Arc::default(),
    );
    ctx.route = Some(RouteRef {
        route_id: "r1".into(),
        service_id: Some("s1".into()),
    });
    ctx.client.authenticate(
        Some(Consumer {
            id: "u1".into(),
            username: None,
            custom_id: None,
        }),
        None,
    );
    let log = LogContext {
        status: Some(StatusCode::OK),
        source: ResponseSource::Service,
        route: None,
        service: None,
        ingress_bytes: 1,
        egress_bytes: 2,
        request_time: Duration::ZERO,
        gateway_time: Duration::ZERO,
        upstream_time: None,
    };
    let check = |ctx: &HttpCtx| {
        let value = log.serialize(ctx);
        let mut text = b"<14>".to_vec();
        log.write_json(ctx, &mut text);
        assert_eq!(String::from_utf8(text).unwrap(), format!("<14>{}", value));
        value
    };
    let value = check(&ctx);
    assert_eq!(value["route"]["tags"], json!(["hidden-1"]));
    assert_eq!(value["service"]["host"], "upstream");
    assert_eq!(value["consumer"]["username"], "ann");

    let fields = ctx.shared.get_or_insert_default::<LogFields>();
    fields.fields.insert("service".into(), json!("override"));
    assert_eq!(check(&ctx)["service"], "override");

    let fields = ctx.shared.get_or_insert_default::<LogFields>();
    fields.private_values.push("hidden-1".into());
    let value = check(&ctx);
    assert_eq!(value["route"]["tags"], json!(["REDACTED"]));
    assert_eq!(value["service"], "override");
}
