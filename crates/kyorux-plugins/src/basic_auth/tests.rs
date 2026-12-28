//! Behaviour vectors from `spec/03-plugins/10-basic-auth/03-access_spec.lua`.

use http::{HeaderMap, Method};
use kyorux_pdk::{LocalBody, MemoryStore, RequestInfo, SharedDicts};
use serde_json::json;

use super::*;

fn context(headers: &[(&str, &str)]) -> HttpCtx {
    let mut store = MemoryStore::new();
    store.insert(
        "consumers",
        json!({"id": "u1", "username": "bob", "custom_id": "bob-external"}),
        &["username"],
    );
    store.insert(
        "consumers",
        json!({"id": "u2", "username": "nobody"}),
        &["username"],
    );
    store.insert(
        "basicauth_credentials",
        json!({
            "id": "cred1",
            "username": "user321",
            "password": BasicAuthCredential::hash_password("u1", b"password:123"),
            "consumer": {"id": "u1"}
        }),
        &["username"],
    );
    let mut request_headers = HeaderMap::new();
    for (name, value) in headers {
        request_headers.append(
            HeaderName::from_bytes(name.as_bytes()).unwrap(),
            value.parse().unwrap(),
        );
    }
    let request = RequestInfo {
        method: Method::GET,
        scheme: "http".into(),
        host: "example.com".into(),
        path: "/request".into(),
        raw_query: None,
        headers: request_headers,
        client_ip: "127.0.0.1".parse().unwrap(),
    };
    HttpCtx::new(request, Arc::new(store), Arc::new(SharedDicts::new()))
}

fn plugin(config: Value, profile: DefaultsProfile) -> Arc<dyn PluginInstance> {
    BasicAuthFactory::new(profile)
        .build(&config, PluginScope::default())
        .unwrap()
}

#[tokio::test]
async fn invalid_credentials_use_the_configured_challenge() {
    let plugin = plugin(json!({"realm": "test-realm"}), DefaultsProfile::Kyorux);
    for header in [
        None,
        Some("Basic %invalid"),
        Some("Basic cGFzc3dvcmQ="),
        Some("Basic dXNlcjMyMQ=="),
        Some("Basic dXNlcjMyMTo="),
        Some("Basic dXNlcjMyMTp3cm9uZw=="),
    ] {
        let headers: Vec<_> = header
            .into_iter()
            .map(|value| ("authorization", value))
            .collect();
        let mut ctx = context(&headers);
        let Flow::Exit(response) = plugin.access(&mut ctx).await.unwrap() else {
            panic!("expected a challenge for {header:?}");
        };
        assert_eq!(response.status, StatusCode::UNAUTHORIZED);
        assert_eq!(
            response.headers[WWW_AUTHENTICATE],
            "Basic realm=\"test-realm\""
        );
        assert_eq!(response.body, LocalBody::Error(Some("Unauthorized".into())));
    }
}

#[tokio::test]
async fn password_with_colon_authenticates_and_identifies_the_actual_credential() {
    let value = "Basic dXNlcjMyMTpwYXNzd29yZDoxMjM=";
    for profile in [DefaultsProfile::Kyorux, DefaultsProfile::Kong] {
        let plugin = plugin(json!({}), profile);
        let mut ctx = context(&[("authorization", value), ("x-anonymous-consumer", "true")]);
        assert!(matches!(
            plugin.access(&mut ctx).await.unwrap(),
            Flow::Continue
        ));
        assert_eq!(ctx.client.credential().unwrap().id, "cred1");
        let upstream = &ctx.upstream.headers;
        assert_eq!(upstream["x-consumer-id"], "u1");
        assert_eq!(upstream["x-consumer-username"], "bob");
        assert_eq!(upstream["x-consumer-custom-id"], "bob-external");
        assert_eq!(upstream["x-credential-identifier"], "user321");
        assert!(!upstream.contains_key("x-anonymous-consumer"));
        assert_eq!(
            upstream.get(AUTHORIZATION).and_then(|v| v.to_str().ok()),
            profile.pick(None, Some(value))
        );
    }
}

#[tokio::test]
async fn anonymous_fallback_distinguishes_invalid_base64_from_invalid_decoded_format() {
    let plugin = plugin(json!({"anonymous": "nobody"}), DefaultsProfile::Kyorux);
    for (value, kept) in [("Basic %invalid", false), ("Basic dXNlcjMyMQ==", true)] {
        let mut ctx = context(&[
            ("authorization", value),
            ("x-consumer-custom-id", "spoofed"),
        ]);
        assert!(matches!(
            plugin.access(&mut ctx).await.unwrap(),
            Flow::Continue
        ));
        assert!(ctx.client.credential().is_none());
        assert_eq!(ctx.client.consumer().unwrap().id, "u2");
        let upstream = &ctx.upstream.headers;
        assert_eq!(upstream["x-anonymous-consumer"], "true");
        assert!(!upstream.contains_key("x-consumer-custom-id"));
        assert_eq!(upstream.contains_key(AUTHORIZATION), kept);
    }
}

#[test]
fn schema_and_plugin_metadata_match_kong() {
    let factory = BasicAuthFactory::new(DefaultsProfile::Kyorux);
    assert_eq!(factory.name(), "basic-auth");
    assert_eq!(factory.priority(), 1100);
    assert_eq!(factory.version(), "3.9.4");
    assert!(factory.no_consumer());
    let errors = factory
        .build(
            &json!({"hide_credentials": null, "anonymous": "", "realm": null, "extra": true}),
            PluginScope::default(),
        )
        .err()
        .unwrap();
    let paths: Vec<_> = errors.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(
        paths,
        [
            "config.hide_credentials",
            "config.realm",
            "config.anonymous",
            "config.extra"
        ]
    );
}
