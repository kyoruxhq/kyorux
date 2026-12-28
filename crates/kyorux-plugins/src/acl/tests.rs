use super::*;

use http::{HeaderMap, Method};
use kyorux_pdk::{Consumer, Credential, LocalBody, MemoryStore, RequestInfo, SharedDicts};
use serde_json::json;

fn context() -> HttpCtx {
    let mut store = MemoryStore::new();
    store.insert_acl_group("member".into(), "staff".into());
    store.insert_acl_group("member".into(), "office".into());
    HttpCtx::new(
        RequestInfo {
            method: Method::GET,
            scheme: "http".into(),
            host: "example.test".into(),
            path: "/".into(),
            raw_query: None,
            headers: HeaderMap::new(),
            client_ip: "127.0.0.1".parse().unwrap(),
        },
        Arc::new(store),
        Arc::new(SharedDicts::new()),
    )
}

fn consumer(id: &str) -> Consumer {
    Consumer {
        id: id.into(),
        username: None,
        custom_id: None,
    }
}

fn credential(consumer_id: Option<&str>) -> Credential {
    Credential {
        id: "credential".into(),
        consumer_id: consumer_id.map(Into::into),
    }
}

fn instance(config: Value) -> Arc<dyn PluginInstance> {
    AclFactory.build(&config, PluginScope::default()).unwrap()
}

fn assert_exit(flow: Flow, status: StatusCode, message: Option<&str>) {
    let Flow::Exit(response) = flow else {
        panic!("expected ACL to reject the request with {status}");
    };
    assert_eq!(response.status, status);
    assert_eq!(response.body, LocalBody::Error(message.map(Into::into)));
}

#[test]
fn schema_requires_one_nonempty_list_and_valid_options() {
    for config in [
        json!({"allow": ["staff"]}),
        json!({"allow": [], "deny": ["staff"]}),
        json!({"allow": ["staff"], "deny": {}, "include_consumer_groups": false}),
    ] {
        instance(config);
    }
    for (config, path, message) in [
        (json!({}), "config", "at least one"),
        (json!({"allow": [], "deny": []}), "config", "at least one"),
        (
            json!({"allow": ["staff"], "deny": ["staff"]}),
            "config",
            "exactly one",
        ),
        (
            json!({"allow": "staff"}),
            "config.allow",
            "expected an array",
        ),
        (
            json!({"allow": [""]}),
            "config.allow[0]",
            "length must be at least 1",
        ),
        (
            json!({"deny": [true]}),
            "config.deny[0]",
            "expected a string",
        ),
        (
            json!({"allow": ["staff"], "hide_groups_header": null}),
            "config.hide_groups_header",
            ERR_REQUIRED,
        ),
        (
            json!({"allow": ["staff"], "always_use_authenticated_groups": "yes"}),
            "config.always_use_authenticated_groups",
            "expected a boolean",
        ),
        (
            json!({"allow": ["staff"], "include_consumer_groups": true}),
            "config.include_consumer_groups",
            "not supported by the Rust engine yet",
        ),
        (
            json!({"allow": ["staff"], "mispelled": true}),
            "config.mispelled",
            "unknown field",
        ),
    ] {
        let errors = AclFactory
            .build(&config, PluginScope::default())
            .err()
            .unwrap();
        assert!(
            errors
                .iter()
                .any(|error| error.path == path && error.message.contains(message)),
            "{errors:?}"
        );
    }
    let scope = PluginScope {
        consumer_id: Some("member".into()),
        ..PluginScope::default()
    };
    let errors = AclFactory
        .build(&json!({"allow": ["staff"]}), scope)
        .err()
        .unwrap();
    assert_eq!(errors, [ConfigError::new("consumer", "value must be null")]);
    assert_eq!(AclFactory.priority(), 950);
    assert_eq!(AclFactory.version(), "3.9.4");
}

#[tokio::test]
async fn missing_identity_and_missing_memberships_follow_lua_access_rules() {
    let allow = instance(json!({"allow": ["staff"]}));
    let deny = instance(json!({"deny": ["staff"]}));
    let mut ctx = context();
    for plugin in [&allow, &deny] {
        assert_exit(
            plugin.access(&mut ctx).await.unwrap(),
            StatusCode::UNAUTHORIZED,
            None,
        );
    }
    ctx.client.authenticate(None, Some(credential(None)));
    assert_exit(
        deny.access(&mut ctx).await.unwrap(),
        StatusCode::FORBIDDEN,
        Some("You cannot consume this service"),
    );

    ctx.client.authenticate(Some(consumer("ungrouped")), None);
    assert_exit(
        allow.access(&mut ctx).await.unwrap(),
        StatusCode::UNAUTHORIZED,
        None,
    );
    assert!(matches!(
        deny.access(&mut ctx).await.unwrap(),
        Flow::Continue
    ));
    assert_eq!(ctx.upstream.headers[X_CONSUMER_GROUPS], "");

    ctx.client
        .authenticate(None, Some(credential(Some("member"))));
    assert!(matches!(
        allow.access(&mut ctx).await.unwrap(),
        Flow::Continue
    ));
    assert_eq!(ctx.upstream.headers[X_CONSUMER_GROUPS], "staff, office");
}

#[tokio::test]
async fn authenticated_groups_override_anonymous_groups_and_optionally_acl_groups() {
    let allow = instance(json!({"allow": ["staff"]}));
    let prefer_authenticated =
        instance(json!({"allow": ["staff"], "always_use_authenticated_groups": true}));
    let deny = instance(json!({"deny": ["blocked"]}));
    let mut ctx = context();
    ctx.upstream
        .headers
        .insert("x-authenticated_groups", "sample".parse().unwrap());
    ctx.shared
        .insert(AuthenticatedGroups(vec!["staff".into(), "remote".into()]));
    assert!(matches!(
        allow.access(&mut ctx).await.unwrap(),
        Flow::Continue
    ));
    assert_eq!(
        ctx.upstream.headers[X_AUTHENTICATED_GROUPS],
        "staff, remote"
    );
    assert!(!ctx.upstream.headers.contains_key(X_CONSUMER_GROUPS));
    assert!(!ctx.upstream.headers.contains_key("x-authenticated_groups"));

    ctx.client.authenticate(Some(consumer("member")), None);
    ctx.shared.insert(AuthenticatedGroups(vec![]));
    assert_exit(
        allow.access(&mut ctx).await.unwrap(),
        StatusCode::FORBIDDEN,
        Some("You cannot consume this service"),
    );
    assert!(matches!(
        deny.access(&mut ctx).await.unwrap(),
        Flow::Continue
    ));
    assert_eq!(ctx.upstream.headers[X_AUTHENTICATED_GROUPS], "");

    ctx.upstream.clear_header(X_AUTHENTICATED_GROUPS.as_str());
    ctx.client
        .authenticate(Some(consumer("member")), Some(credential(Some("member"))));
    assert!(matches!(
        allow.access(&mut ctx).await.unwrap(),
        Flow::Continue
    ));
    assert_eq!(ctx.upstream.headers[X_CONSUMER_GROUPS], "staff, office");
    assert!(!ctx.upstream.headers.contains_key(&X_AUTHENTICATED_GROUPS));
    assert_exit(
        prefer_authenticated.access(&mut ctx).await.unwrap(),
        StatusCode::FORBIDDEN,
        Some("You cannot consume this service"),
    );

    ctx.shared.remove::<AuthenticatedGroups>();
    assert!(matches!(
        prefer_authenticated.access(&mut ctx).await.unwrap(),
        Flow::Continue
    ));
    assert_eq!(ctx.upstream.headers[X_CONSUMER_GROUPS], "staff, office");
}
