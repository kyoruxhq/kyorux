//! Vectors from spec/03-plugins/30-session/{01-access,03-session}_spec.lua.
use super::*;
use http::HeaderMap;
use kyorux_pdk::{Consumer, MemoryStore, RequestInfo, SharedDicts};

fn request(cookie: &str) -> HttpCtx {
    let mut store = MemoryStore::new();
    store.insert(
        "consumers",
        json!({"id":"u","username":"coop","custom_id":"external"}),
        &["username"],
    );
    let mut headers = HeaderMap::new();
    if !cookie.is_empty() {
        headers.insert(COOKIE, cookie.parse().unwrap());
    }
    HttpCtx::new(
        RequestInfo {
            scheme: "https".into(),
            method: Method::GET,
            host: "example.com".into(),
            path: "/".into(),
            raw_query: None,
            headers,
            client_ip: "127.0.0.1".parse().unwrap(),
        },
        Arc::new(store),
        Arc::new(SharedDicts::new()),
    )
}

fn login(plugin: &SessionPlugin) -> HttpCtx {
    let mut ctx = request("");
    ctx.client.authenticate(
        Some(Consumer {
            id: "u".into(),
            username: None,
            custom_id: Some("initial".into()),
        }),
        Some(Credential {
            id: "key".into(),
            consumer_id: Some("u".into()),
        }),
    );
    ctx.shared.insert(AuthenticatedGroups(vec![
        "agents".into(),
        "doubleagents".into(),
    ]));
    plugin.header_filter(&mut ctx).unwrap();
    ctx
}

fn cookie(ctx: &HttpCtx) -> &str {
    ctx.response.headers[SET_COOKIE]
        .to_str()
        .unwrap()
        .split_once(';')
        .unwrap()
        .0
}

#[test]
fn rejects_database_storage_and_invalid_settings() {
    let errors=SessionPlugin::parse(&json!({"storage":"kong","logout_methods":["PATCH"],"request_headers":["bad"],"cookie_same_site":"off","cookie_domain":"a;b","extra":true})).err().unwrap();
    assert!(
        errors
            .iter()
            .any(|e| e.path == "config.storage" && e.message.contains("requires a database"))
    );
    for field in [
        "logout_methods[0]",
        "request_headers[0]",
        "cookie_same_site",
        "cookie_domain",
        "extra",
    ] {
        assert!(errors.iter().any(|e| e.path == format!("config.{field}")));
    }
}

#[test]
fn default_and_legacy_cookie_settings() {
    let default = SessionPlugin::parse(&Value::Null).unwrap();
    let ctx = login(&default);
    let value = ctx.response.headers[SET_COOKIE].to_str().unwrap();
    assert!(value.starts_with("session="));
    assert!(value.ends_with("; Path=/; SameSite=Strict; Secure; HttpOnly"));
    assert_eq!(ctx.response.headers.get_all(SET_COOKIE).iter().count(), 1);
    let legacy = SessionPlugin::parse(&json!({
        "cookie_name":"da_cookie","cookie_samesite":"off","cookie_httponly":false,
        "cookie_secure":false,"cookie_domain":"example.com","cookie_path":"/account",
        "cookie_persistent":true,"remember_rolling_timeout":3600,
        "cookie_idletime":0,"cookie_lifetime":100,"response_headers":["timeout","idling-timeout"]
    }))
    .unwrap();
    let ctx = login(&legacy);
    let cookies: Vec<_> = ctx
        .response
        .headers
        .get_all(SET_COOKIE)
        .iter()
        .map(|h| h.to_str().unwrap())
        .collect();
    assert_eq!(cookies.len(), 2);
    assert!(cookies[0].starts_with("da_cookie="));
    assert!(cookies[0].ends_with("; Domain=example.com; Path=/account; SameSite=Lax"));
    assert!(cookies[1].starts_with("remember="));
    assert!(cookies[1].contains("; Expires="));
    assert!(cookies[1].ends_with("; Max-Age=3600"));
    assert_eq!(ctx.response.headers["session-timeout"], "100");
    assert!(!ctx.response.headers.contains_key("session-idling-timeout"));
}

#[tokio::test]
async fn restores_live_consumer_stored_subject_credential_and_groups() {
    let plugin = SessionPlugin::parse(
        &json!({"request_headers":["subject","id"],"response_headers":["id"]}),
    )
    .unwrap();
    let issued = login(&plugin);
    let mut ctx = request(cookie(&issued));
    assert!(matches!(
        plugin.access(&mut ctx).await.unwrap(),
        Flow::Continue
    ));
    assert_eq!(ctx.client.credential().unwrap().id, "key");
    assert_eq!(ctx.upstream.headers["x-credential-identifier"], "key");
    assert_eq!(ctx.upstream.headers["x-consumer-username"], "coop");
    assert_eq!(ctx.upstream.headers["x-consumer-custom-id"], "external");
    assert_eq!(ctx.upstream.headers["session-subject"], "initial");
    assert_eq!(
        ctx.upstream.headers["session-id"],
        issued.response.headers["session-id"]
    );
    assert_eq!(
        ctx.upstream.headers["x-authenticated-groups"],
        "agents, doubleagents"
    );
    assert_eq!(
        ctx.shared.get::<AuthenticatedGroups>().unwrap().0,
        ["agents", "doubleagents"]
    );
    plugin.header_filter(&mut ctx).unwrap();
    assert!(!ctx.response.headers.contains_key(SET_COOKIE));

    // A later AND auth plugin replaced the credential.
    ctx.client.authenticate(
        ctx.client.consumer().cloned(),
        Some(Credential {
            id: "new".into(),
            consumer_id: Some("u".into()),
        }),
    );
    ctx.response
        .headers
        .append(SET_COOKIE, HeaderValue::from_static("other=upstream"));
    plugin.header_filter(&mut ctx).unwrap();
    assert_eq!(ctx.response.headers[SET_COOKIE], "other=upstream");
    let new = ctx
        .response
        .headers
        .get_all(SET_COOKIE)
        .iter()
        .nth(1)
        .unwrap()
        .to_str()
        .unwrap();
    let mut next = request(new);
    plugin.access(&mut next).await.unwrap();
    assert_eq!(next.client.credential().unwrap().id, "new");
}

#[tokio::test]
async fn invalid_cookie_is_ignored_and_deleted_consumer_is_logged_out() {
    let plugin = SessionPlugin::parse(&json!({})).unwrap();
    for invalid in ["", "session=not-a-session"] {
        let mut ctx = request(invalid);
        ctx.request.method = Method::DELETE;
        ctx.request.raw_query = Some("session_logout".into());
        assert!(matches!(
            plugin.access(&mut ctx).await.unwrap(),
            Flow::Continue
        ));
        assert!(ctx.client.consumer().is_none());
        assert!(!ctx.response.headers.contains_key(SET_COOKIE));
    }
    let missing = plugin
        .session
        .create(json!([[["missing", "key"], "default", "gone"]]))
        .save_cookie(now())
        .unwrap();
    let mut ctx = request(&missing[0]);
    assert!(matches!(
        plugin.access(&mut ctx).await.unwrap(),
        Flow::Continue
    ));
    assert!(ctx.client.consumer().is_none());
    assert!(
        ctx.response.headers[SET_COOKIE]
            .to_str()
            .unwrap()
            .ends_with("Max-Age=0")
    );
}

#[tokio::test]
async fn logout_method_query_and_body_gates() {
    let default = SessionPlugin::parse(&Value::Null).unwrap();
    let enabled = SessionPlugin::parse(&json!({"read_body_for_logout":true})).unwrap();
    let login = login(&default);
    for method in [Method::POST, Method::DELETE] {
        let mut ctx = request(cookie(&login));
        ctx.request.method = method;
        assert!(enabled.needs_request_body_for(&ctx));
        assert!(!default.needs_request_body_for(&ctx));
        for (value, expected) in [(json!(false), false), (json!(0), true), (json!(""), true)] {
            ctx.upstream
                .set_body(&json!({"session_logout":value}), Some("application/json"))
                .unwrap();
            assert_eq!(enabled.logout_requested(&ctx).await, expected);
            assert!(!default.logout_requested(&ctx).await);
        }
        ctx.request.raw_query = Some("session_logout=".into());
        assert!(!enabled.needs_request_body_for(&ctx));
        assert!(default.logout_requested(&ctx).await);
    }
    let mut ctx = request(cookie(&login));
    ctx.request.raw_query = Some("session_logout".into());
    assert!(!default.logout_requested(&ctx).await);
    assert!(!enabled.needs_request_body_for(&ctx));
    ctx.request.method = Method::PUT;
    assert!(!enabled.logout_requested(&ctx).await);
}

#[tokio::test]
async fn logout_drops_only_the_current_audience() {
    let a = SessionPlugin::parse(&json!({"audience":"a"})).unwrap();
    let b = SessionPlugin::parse(&json!({"audience":"b"})).unwrap();
    let first = login(&a);
    let mut second = request(cookie(&first));
    b.access(&mut second).await.unwrap();
    assert!(second.client.credential().is_none());
    second.client = first.client.clone();
    b.header_filter(&mut second).unwrap();
    let mut logout = request(cookie(&second));
    logout.request.method = Method::POST;
    logout.request.raw_query = Some("session_logout=false".into());
    assert!(matches!(
        a.access(&mut logout).await.unwrap(),
        Flow::Exit(_)
    ));
    let mut next = request(cookie(&logout));
    a.access(&mut next).await.unwrap();
    assert!(next.client.credential().is_none());
    b.access(&mut next).await.unwrap();
    assert_eq!(next.client.credential().unwrap().id, "key");
}

#[tokio::test]
async fn custom_vault_session_tracks_rotation_and_missing_secrets() {
    use kyorux_pdk::vault::{CustomVaults, VaultError};
    use std::collections::BTreeSet;

    struct Vault {
        secret: Mutex<Option<String>>,
        names: BTreeSet<String>,
        properties: BTreeSet<String>,
    }
    impl CustomVaults for Vault {
        fn contains(&self, backend: &str) -> bool {
            self.names.contains(backend)
        }
        fn names(&self) -> &BTreeSet<String> {
            &self.names
        }
        fn properties(&self) -> &BTreeSet<String> {
            &self.properties
        }
        fn get(&self, _: &str) -> Result<String, VaultError> {
            self.secret
                .lock()
                .unwrap()
                .clone()
                .ok_or_else(|| VaultError::Unavailable("no value found".into()))
        }
        fn cached(&self, reference: &str) -> Result<String, VaultError> {
            self.get(reference)
        }
    }
    let vault = Arc::new(Vault {
        secret: Mutex::new(None),
        names: BTreeSet::from(["fixture".into()]),
        properties: BTreeSet::new(),
    });
    let settings = kyorux_pdk::BuildSettings {
        custom_vaults: Some(vault.clone()),
        ..Default::default()
    };
    let plugin = settings
        .scope(|| {
            SessionFactory.build(
                &json!({"secret":"{vault://fixture/secret}"}),
                PluginScope::default(),
            )
        })
        .unwrap();
    let mut ctx = request("");
    plugin.access(&mut ctx).await.unwrap();
    ctx.client.authenticate(
        Some(Consumer {
            id: "u".into(),
            username: Some("coop".into()),
            custom_id: None,
        }),
        Some(Credential {
            id: "key".into(),
            consumer_id: Some("u".into()),
        }),
    );
    plugin.header_filter(&mut ctx).unwrap();
    assert!(!ctx.response.headers.contains_key(SET_COOKIE));

    *vault.secret.lock().unwrap() = Some("first".into());
    let mut ctx = request("");
    plugin.access(&mut ctx).await.unwrap();
    ctx.client.authenticate(
        Some(Consumer {
            id: "u".into(),
            username: Some("coop".into()),
            custom_id: None,
        }),
        Some(Credential {
            id: "key".into(),
            consumer_id: Some("u".into()),
        }),
    );
    // Rotate between access and header filter. The request keeps its original secret.
    *vault.secret.lock().unwrap() = Some("second".into());
    plugin.header_filter(&mut ctx).unwrap();
    let cookie = cookie(&ctx);
    let first = SessionPlugin::parse(&json!({"secret":"first"})).unwrap();
    let mut restored = request(cookie);
    first.access(&mut restored).await.unwrap();
    assert_eq!(restored.client.consumer().unwrap().id, "u");
    let mut next = request(cookie);
    plugin.access(&mut next).await.unwrap();
    assert!(next.client.consumer().is_none());

    let cached = VaultSession::new(&json!({}), "{vault://fixture/secret}", vault).unwrap();
    assert!(
        std::thread::scope(|scope| scope
            .spawn(|| {
                let _guard = cached.current.lock().unwrap();
                panic!("constructor did not complete");
            })
            .join())
        .is_err()
    );
    assert!(cached.active().is_some());
}

#[tokio::test]
async fn external_authentication_and_session_restore_follow_plugin_order() {
    let plugin = SessionPlugin::parse(
        &json!({"request_headers": ["subject"], "response_headers": ["subject"]}),
    )
    .unwrap();
    let logged_in = login(&plugin);
    let consumer = Consumer {
        id: "external".into(),
        username: Some("external".into()),
        custom_id: None,
    };
    for external_first in [true, false] {
        let mut ctx = request(cookie(&logged_in));
        if external_first {
            crate::auth::set_external_consumer(&mut ctx, consumer.clone());
            plugin.access(&mut ctx).await.unwrap();
            assert_eq!(ctx.client.credential().unwrap().id, "key");
            assert_eq!(ctx.client.consumer().unwrap().id, "u");
        } else {
            plugin.access(&mut ctx).await.unwrap();
            assert!(ctx.shared.get::<AuthenticatedGroups>().is_some());
            crate::auth::set_external_consumer(&mut ctx, consumer.clone());
            assert!(ctx.shared.get::<AuthenticatedGroups>().is_none());
            assert!(ctx.shared.get::<Restored>().is_none());
            assert!(!ctx.upstream.headers.contains_key("session-subject"));
            assert!(!ctx.response.headers.contains_key("session-subject"));
            assert!(ctx.client.credential().is_none());
            assert!(ctx.client.is_authenticated());
            assert_eq!(ctx.client.consumer().unwrap().id, "external");
            // Session persistence requires a real gateway credential.
            ctx.response.headers.clear();
            plugin.header_filter(&mut ctx).unwrap();
            assert!(!ctx.response.headers.contains_key(SET_COOKIE));
        }
    }
}
