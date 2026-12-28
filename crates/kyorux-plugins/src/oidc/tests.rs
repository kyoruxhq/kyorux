//! Cases from 01-schema, 02-token, 03-access and 07-coordination at 8721e38d9.
use super::*;
use http::HeaderValue;
use kyorux_pdk::{MemoryStore, RequestInfo};
use serde_json::json;
use std::{
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    task::JoinSet,
};

fn base(extra: Value) -> Value {
    let mut v = json!({"issuer":"https://idp.test","audiences":["api"]});
    v.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    v
}
pub(super) fn config(extra: Value) -> Config {
    Config::parse(&base(extra), &["http"]).unwrap()
}
fn rejects(extra: Value, needle: &str) {
    let errors = Config::parse(&base(extra), &["http"])
        .err()
        .expect("expected invalid config");
    assert!(
        errors
            .iter()
            .any(|e| e.path.contains(needle) || e.message.contains(needle)),
        "{needle} in {errors:?}"
    );
}

#[test]
fn secure_defaults_and_presets() {
    let c = config(json!({}));
    assert!(c.verify && c.bearer && c.hide && c.preflight && !c.introspection);
    assert_eq!(c.allowed_algs, ["RS256", "PS256", "ES256"]);
    assert_eq!(c.required_claims, ["exp"]);
    assert_eq!((c.jwt_ttl, c.active_ttl, c.negative_ttl), (60, 60, 5));
    assert_eq!(c.scope_claims, ["scope", "scp"]);
    assert_eq!(c.realm, "kyorux");
    assert_eq!(c.unavailable, 503);
    assert_eq!(
        c.discovery_url,
        "https://idp.test/.well-known/openid-configuration"
    );
}

// Preset matrix from 01-schema_spec.lua:145-189 and presets.lua, 8721e38d9.
#[test]
fn effective_provider_presets_and_explicit_overrides() {
    let post = "post_logout_redirect_uri";
    for (provider, audience, groups, redirect, hint, revoke_access, inspect) in [
        ("generic", "aud", None, post, true, true, true),
        ("keycloak", "aud", Some("groups"), post, true, true, true),
        ("okta", "aud", Some("groups"), post, true, true, true),
        ("auth0", "aud", None, post, true, false, false),
        (
            "cognito",
            "client_id",
            Some("cognito:groups"),
            "logout_uri",
            false,
            false,
            false,
        ),
        ("entra", "aud", Some("groups"), post, true, true, false),
        ("google", "aud", None, post, true, true, false),
    ] {
        let c = config(json!({"provider":provider}));
        assert!(c.bearer && !c.introspection && c.browser.is_none());
        assert_eq!(c.groups_claim.as_deref(), groups);
        assert_eq!(c.audience_claim, audience);
        let browser = |extra: Value| {
            let mut v =
                json!({"provider":provider,"post_logout_redirect_uri":"https://app.test/bye"});
            v.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            web(v)
        };
        assert!(browser(json!({})).browser.unwrap().revoke.is_empty());
        let b = browser(json!({"revoke_tokens_on_logout":true}))
            .browser
            .unwrap();
        assert_eq!(b.redirect_param, redirect);
        assert_eq!(b.client_param, "client_id");
        assert_eq!(b.hint, hint);
        let types = ["refresh_token", "access_token"];
        assert_eq!(b.revoke, types[..if revoke_access { 2 } else { 1 }]);
        let explicit = browser(json!({"audience_claim":"aud","groups_claim":"roles",
            "logout_redirect_param":"return_to","logout_client_id_param":"app_id",
            "logout_id_token_hint":!hint,"revoke_tokens_on_logout":true,"revoke_token_types":["access_token"]}));
        assert_eq!(explicit.audience_claim, "aud");
        assert_eq!(explicit.groups_claim.as_deref(), Some("roles"));
        let b = explicit.browser.unwrap();
        assert_eq!(b.redirect_param, "return_to");
        assert_eq!(b.client_param, "app_id");
        assert_eq!(b.hint, !hint);
        assert_eq!(b.revoke, ["access_token"]);
        let v = base(
            json!({"provider":provider,"auth_methods":["introspection"],"client_id":"gw","client_secret":"s"}),
        );
        assert_eq!(Config::parse(&v, &["http"]).is_ok(), inspect);
    }
}

#[test]
fn unsupported_and_inconsistent_fields_are_named() {
    for (extra, field) in [
        (json!({"issuer":null}), "issuer"),
        (json!({"audiences":[]}), "audiences"),
        (json!({"provider":"custom"}), "provider"),
        (json!({"jwt_cache_ttl":3601}), "jwt_cache_ttl"),
        (json!({"auth_methods":[]}), "auth_methods"),
        (json!({"auth_methods":["introspection"]}), "client_id"),
        (
            json!({"auth_methods":["introspection"],"client_id":"gw"}),
            "client_secret",
        ),
        (json!({"client_auth_method":"none","pkce":false}), "pkce"),
        (
            json!({"provider_unavailable_status":499}),
            "provider_unavailable_status",
        ),
        (json!({"introspect_jwts":true}), "introspect_jwts"),
        (
            json!({"forward_access_token":"X-Token","forward_id_token":"x-token"}),
            "already set",
        ),
        (
            json!({"forward_access_token":"X-Token","forward_id_token":"x_token"}),
            "already set",
        ),
        (
            json!({"logout_client_id_param":"id_token_hint"}),
            "must be distinct",
        ),
        (
            json!({"logout_allowed_origins":["https://Example.test:443"]}),
            "must be written",
        ),
        (
            json!({"upstream_headers":[{"header":"X-Claim","claim":"sub","typo":1}]}),
            "typo",
        ),
        (json!({"bogus":true}), "bogus"),
        (json!({"redis":{"typo":true}}), "redis.typo"),
    ] {
        rejects(extra, field);
    }
    for alg in ["HS256", "HS384", "HS512", "none", "Ed25519"] {
        rejects(json!({"allowed_algs":[alg]}), "allowed_algs");
    }
    for name in [
        "Cookie",
        "Authorization",
        "Host",
        "TE",
        "Expect",
        "x-consumer-groups",
        "X-Forwarded-Path",
        "X-Real-IP",
        "content-length",
        "X-Authenticated-Groups",
        "x-credential-identifier",
        "X_Consumer-Username",
        "X-Forwarded_Host",
        "Content_Length",
    ] {
        rejects(
            json!({"upstream_headers":[{"claim":"sub","header":name}]}),
            "cannot be",
        );
    }
    config(json!({"forward_access_token":"Authorization","jwt_cache_ttl":0}));
}

#[test]
fn validate_browser_config_with_references() {
    let mut login = json!({"issuer":"https://idp.test","auth_methods":["session","authorization_code"],"redirect_uri":"https://app.test/cb","session_secret":"0123456789abcdef0123456789abcdef","client_id":"gw","client_secret":"{vault://env/cargo-pkg-name}","session_storage":"redis","redis":{"host":"cache.test"}});
    assert_eq!(
        Config::parse(&login, &["https"]).unwrap().client_secret,
        env!("CARGO_PKG_NAME")
    );
    assert!(Config::parse(&login, &["grpc"]).is_err());
    for (field, value) in [
        ("scopes", json!(["email"])),
        ("session_secret", json!("short")),
        ("session_secret_fallbacks", json!(["short"])),
        ("redis", json!({})),
        ("logout_path", json!("/cb")),
        ("redirect_uri", json!("https://app.test/")),
        ("auth_methods", json!(["authorization_code"])),
    ] {
        let mut bad = login.clone();
        bad[field] = value;
        rejects(bad, field);
    }
    for path in ["/call%62ack", "/cb;v=1", "/a//cb", "/./cb", "/a/../cb"] {
        login["redirect_uri"] = json!(format!("https://app.test{path}"));
        rejects(login.clone(), "plain path");
    }
}

#[test]
fn provider_authority_is_literal_and_urls_are_redacted() {
    for bad in [
        "http://localhost.:9000",
        "http://127.attacker.test",
        "http://idp.test?x=@127.0.0.1/jwks",
        "https://idp.test:0",
        "https://[::1]:8443?x=]",
        "https://host:99999",
        "https://host/a b",
        "https://host/#x",
        "https://host/\r\n",
    ] {
        assert!(urls::provider(bad, false).is_err(), "{bad}");
    }
    for good in ["http://[::1]:9000", "http://127.1.2.3", "http://localhost"] {
        assert!(urls::provider(good, false).is_ok());
        assert!(urls::provider(good, true).is_err());
    }
    for good in [
        "https://idp.test?subject=operator@example.test",
        "https://idp.test/jwks/@keyset",
        "https://[2001:db8::1]:8443/path",
    ] {
        assert!(urls::provider(good, true).is_ok(), "{good}");
    }
    let errors=Config::parse(&base(json!({"issuer":"https://user:secret@idp.test","https_proxy":"http://user:secret@proxy"})),&["http"]).err().unwrap();
    assert_eq!(errors.len(), 2);
    assert!(!format!("{errors:?}").contains("secret"));
}

#[test]
fn bearer_shape_and_claim_boundaries() {
    assert_eq!(credentials(b"bEaReR  ab+c/= ", 12), Ok("ab+c/="));
    for raw in ["Bearer", "Bearer\tx", "Bearer a b"] {
        assert_eq!(credentials(raw.as_bytes(), 12), Err(Failure::Malformed));
    }
    for raw in ["Bearer a=b", "Bearer @", "Bearer long"] {
        assert_eq!(credentials(raw.as_bytes(), 3), Err(Failure::Invalid));
    }
    assert_eq!(credentials(b"Basic x", 12), Err(Failure::Missing));
    let c = config(json!({}));
    let claims =
        json!({"iss":"https://idp.test","aud":["other","api"],"exp":71,"nbf":130,"iat":130});
    assert_eq!(token::validate(&c, &claims, false, 100.), Ok(()));
    for (key, value) in [
        ("iss", json!("https://idp.test/")),
        ("aud", json!(true)),
        ("exp", json!(70)),
        ("exp", Value::Null),
        ("iat", json!(131)),
        ("nbf", json!("0")),
    ] {
        let mut bad = claims.clone();
        bad[key] = value;
        assert_eq!(
            token::validate(&c, &bad, false, 100.),
            Err(Failure::Invalid)
        );
    }
    assert!(token::validate(&c, &json!({"aud":"api","exp":120,"iat":500}), true, 100.).is_ok());
}

fn context() -> HttpCtx {
    let mut store = MemoryStore::new();
    store.insert("consumers", json!({"username":"1","id":"a"}), &["username"]);
    HttpCtx::new(
        RequestInfo {
            method: Method::GET,
            scheme: "http".into(),
            host: "app".into(),
            path: "/".into(),
            raw_query: None,
            headers: Default::default(),
            client_ip: "127.0.0.1".parse().unwrap(),
        },
        Arc::new(store),
        Arc::default(),
    )
}

#[tokio::test]
async fn preflight_clears_all_configured_header_spellings_and_preserves_trusted_identity() {
    let c = config(json!({
        "run_on_preflight": false,
        "upstream_headers": [{"header": "X_User-Email", "claim": "email"}],
        "forward_access_token": "X-Access-Token",
        "forward_id_token": "X-ID_Token"
    }));
    let oidc = Oidc(Provider::new(c, PluginScope::default(), "headers").unwrap());
    let mut ctx = context();
    ctx.request.method = Method::OPTIONS;
    ctx.client.authenticate(
        None,
        Some(kyorux_pdk::Credential {
            id: "alice".into(),
            consumer_id: None,
        }),
    );
    ctx.shared
        .insert(crate::acl::AuthenticatedGroups(vec!["staff".into()]));
    let aliases = [
        "X_User-Email",
        "x-user_email",
        "x-user-email",
        "x-access-token",
        "X_Access_TOKEN",
        "x-access_token",
        "x-id_token",
        "X_ID-Token",
        "x-id-token",
        "X_Credential-Identifier",
        "X_Authenticated-Groups",
    ];
    for name in aliases {
        let header = http::HeaderName::try_from(name).unwrap();
        ctx.upstream
            .header_name_overrides
            .insert(header.clone(), name.into());
        for value in ["sample", "duplicate"] {
            ctx.upstream
                .headers
                .append(header.clone(), HeaderValue::from_static(value));
        }
    }
    ctx.upstream
        .headers
        .insert("x-credential-identifier", HeaderValue::from_static("alice"));
    ctx.upstream
        .headers
        .insert("x-user-email-format", HeaderValue::from_static("plain"));
    assert!(matches!(
        oidc.access(&mut ctx).await.unwrap(),
        Flow::Continue
    ));
    for name in aliases {
        let header = http::HeaderName::try_from(name).unwrap();
        assert!(!ctx.upstream.headers.contains_key(&header), "{name}");
        assert!(
            !ctx.upstream.header_name_overrides.contains_key(&header),
            "{name}"
        );
    }
    assert_eq!(ctx.upstream.headers["x-credential-identifier"], "alice");
    assert_eq!(ctx.upstream.headers["x-authenticated-groups"], "staff");
    assert_eq!(ctx.upstream.headers["x-user-email-format"], "plain");
}

#[test]
fn first_present_claim_scope_group_and_header_rules() {
    let c = config(
        json!({"consumer_claim":["a","b"],"groups_claim":"groups","required_scopes":["read","write"],"scopes_match":"any","upstream_headers":[{"header":"x-good","claim":"b"},{"header":"x-bad","claim":"unsafe"}]}),
    );
    let mut ctx = context();
    let mut d = json!({"a":null,"b":1.0,"groups":["blue",false],"azp":"service","scp":["read"],"unsafe":"foo\r\nX: bad"});
    identity::apply(&c, &mut ctx, d.clone(), "bearer").unwrap();
    assert_eq!(
        ctx.client.credential().unwrap().id,
        "https://idp.test|service"
    );
    assert_eq!(ctx.upstream.headers["x-good"], "1");
    assert!(!ctx.upstream.headers.contains_key("x-bad"));
    assert_eq!(
        ctx.shared
            .get::<crate::acl::AuthenticatedGroups>()
            .unwrap()
            .0,
        ["blue"]
    );
    assert_eq!(ctx.shared.get::<OidcIdentity>().unwrap().scopes, ["read"]);
    for bad in [json!(""), json!(false), json!([]), json!("missing")] {
        d["a"] = bad;
        assert_eq!(
            identity::apply(&c, &mut ctx, d.clone(), "bearer"),
            Err(Failure::Invalid)
        );
    }
    for scope in [json!("read\twrite"), json!(false), json!(["read", 3])] {
        d["scope"] = scope;
        assert_eq!(
            identity::apply(&c, &mut ctx, d.clone(), "bearer"),
            Err(Failure::Forbidden)
        );
    }
    ctx.upstream.headers.append(
        header::COOKIE,
        "x_OIDC_0123abcd_login9=a; theme=dark".parse().unwrap(),
    );
    ctx.upstream.headers.append(
        header::COOKIE,
        "y_oidc_0123abcd_lid=z; x_oidc_0123abcd2=b".parse().unwrap(),
    );
    identity::hide(&c, &mut ctx, true, true, None);
    assert_eq!(ctx.upstream.headers["cookie"], "theme=dark");
}

async fn server(responses: Vec<Value>) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0; 4096];
            let _ = stream.read(&mut buf).await.unwrap();
            let index = count.fetch_add(1, Ordering::SeqCst);
            let body = responses[index.min(responses.len() - 1)].to_string();
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).await.unwrap();
        }
    });
    (url, calls)
}

fn provider(url: &str, active: u64, negative: u64) -> Arc<Provider> {
    provider_with_timeout(url, active, negative, 5000)
}

fn provider_with_timeout(url: &str, active: u64, negative: u64, timeout: u64) -> Arc<Provider> {
    let c = config(json!({
        "timeout":timeout,
        "auth_methods":["bearer","introspection"],
        "issuer":url,
        "jwks_uri":url,
        "introspection_endpoint":url,
        "client_id":"gw",
        "client_secret":"s",
        "ssl_verify":false,
        "jwks_cache_ttl":60,
        "introspection_cache_ttl":active,
        "introspection_negative_ttl":negative
    }));
    Provider::new(c, PluginScope::default(), "test").unwrap()
}

#[tokio::test]
async fn provider_reads_share_idle_connections_across_instances() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = accepted.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut stream = BufReader::new(stream);
                let mut line = String::new();
                while stream.read_line(&mut line).await.unwrap_or(0) > 0 {
                    if line == "\r\n" {
                        let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
                        stream.get_mut().write_all(ok).await.unwrap();
                    }
                    line.clear();
                }
            });
        }
    });
    // Two routes with the same provider, as in the QA rig: JWKS after introspection.
    // Clients are shared per timeout. A value of its own keeps the connections of
    // tests that run in parallel out of this pool.
    let provider = || provider_with_timeout(&url, 0, 0, 4999);
    for p in [provider(), provider()] {
        p.request(&url, None).await.unwrap();
    }
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn concurrent_misses_share_one_call_and_zero_ttl_revocation_survives_reload() {
    let (url, calls) = server(vec![
        json!({"active":true,"aud":"api","exp":4102444800u64,"large":"x".repeat(32768)}),
        json!({"active":false}),
    ])
    .await;
    let p = provider(&url, 60, 5);
    let mut tasks = JoinSet::new();
    for _ in 0..24 {
        let p = p.clone();
        tasks.spawn(async move { p.introspect("opaque").await });
    }
    while let Some(answer) = tasks.join_next().await {
        assert!(answer.unwrap().is_ok());
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let uncached = provider(&url, 0, 0);
    assert_eq!(uncached.introspect("opaque").await, Err(Failure::Invalid));
    assert_eq!(p.introspect("opaque").await, Err(Failure::Invalid));
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn inactive_cache_without_active_cache() {
    let yes = json!({"active":true,"aud":"api","exp":4102444800u64});
    let (url, calls) = server(vec![yes.clone(), yes, json!({"active":false})]).await;
    let p = provider(&url, 0, 5);
    for _ in 0..2 {
        p.introspect("active").await.unwrap();
    }
    for _ in 0..2 {
        assert!(p.introspect("inactive").await.is_err());
    }
    assert_eq!(calls.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn unknown_kids_share_one_forced_refresh_and_identical_generation() {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
    let (url, calls) = server(vec![json!({"keys":[]})]).await;
    let p = provider(&url, 60, 5);
    let gen1 = p.document(&url, false, false).await.unwrap().generation;
    for kid in 0..1000 {
        let header = B64.encode(json!({"alg":"RS256","kid":kid.to_string()}).to_string());
        assert_eq!(
            p.verify(&format!("{header}.e30.AA")).await,
            Err(Failure::Invalid)
        );
    }
    assert_eq!(
        p.document(&url, false, false).await.unwrap().generation,
        gen1
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn stale_refresh_is_async_and_grace_is_bounded() {
    let (url, calls) = server(vec![json!({"keys":[]}), json!({"keys":{}})]).await;
    let p = provider(&url, 60, 5);
    let mut tasks = RevisionTasks::default();
    let mut jobs = JoinSet::new();
    p.start(&mut tasks);
    tasks.start(&mut jobs);
    let old = p.document(&url, false, false).await.unwrap();
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(61)).await;
    tokio::time::resume();
    assert_eq!(
        p.document(&url, false, false).await.unwrap().generation,
        old.generation
    );
    tokio::time::timeout(Duration::from_secs(3), async {
        while calls.load(Ordering::SeqCst) < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        p.document(&url, false, false).await.unwrap().generation,
        old.generation
    );
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(86400)).await;
    tokio::time::resume();
    assert!(matches!(
        p.document(&url, false, false).await,
        Err(Failure::Unavailable)
    ));
}

#[tokio::test]
async fn discovery_revalidates_issuer_and_every_advertised_endpoint() {
    let (url, calls) = server(vec![
        json!({"issuer":"https://idp.test","jwks_uri":"https://idp.test/keys"}),
    ])
    .await;
    let build = |issuer: &str| {
        Provider::new(
            config(json!({"issuer":issuer,"discovery_url":url,"ssl_verify":false})),
            PluginScope::default(),
            "test",
        )
        .unwrap()
    };
    assert_eq!(
        build("https://idp.test").endpoint(true).await.unwrap(),
        "https://idp.test/keys"
    );
    assert_eq!(
        build("https://other.test").endpoint(true).await,
        Err(Failure::Unavailable)
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let (url,_)=server(vec![json!({"issuer":"https://idp.test","jwks_uri":"https://idp.test/keys","userinfo_endpoint":"http://idp.test/userinfo"})]).await;
    let c = config(json!({"discovery_url":url,"ssl_verify":false}));
    let p = Provider::new(c, PluginScope::default(), "test").unwrap();
    assert_eq!(p.endpoint(true).await, Err(Failure::Unavailable));
}

#[tokio::test]
async fn jwt_shaped_tokens_only_use_introspection_when_requested() {
    let (url, calls) = server(vec![json!({"active":true,"aud":"api","exp":4102444800u64})]).await;
    for enabled in [false, true] {
        let c = config(
            json!({"issuer":url,"auth_methods":["bearer","introspection"],"introspection_endpoint":url,
            "introspect_jwts":enabled,"client_id":"gw","client_secret":"s","ssl_verify":false}),
        );
        let instance = Oidc(Provider::new(c, PluginScope::default(), "test").unwrap());
        let mut ctx = context();
        assert_eq!(
            instance
                .authenticate(&mut ctx, b"Bearer a.b.c")
                .await
                .is_ok(),
            enabled
        );
        assert_eq!(calls.load(Ordering::SeqCst), usize::from(enabled));
    }
}

// 04-login and 06-login-flow, 8721e38d9.
fn web(extra: Value) -> Config {
    let mut v = json!({"auth_methods":["session","authorization_code"],"refresh_tokens":false,
        "client_id":"web","client_auth_method":"none","session_secret":"0123456789abcdef0123456789abcdef",
        "redirect_uri":"https://app.test/callback","logout_path":"/logout"});
    v.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    config(v)
}

#[test]
fn browser_login_rate_limit_bounds() {
    assert_eq!(web(json!({})).browser.unwrap().login_limit, 20);
    for value in [0, 1_000_000] {
        let c = web(json!({"session_login_rate_limit":value}));
        assert_eq!(c.browser.unwrap().login_limit, value);
    }
    for value in [json!(-1), json!(1.5), json!(1_000_001)] {
        rejects(
            json!({"session_login_rate_limit":value}),
            "session_login_rate_limit",
        );
    }
}

#[test]
fn native_browser_and_referenceable_fields() {
    let defaults = config(
        json!({"auth_methods":["session"],"client_id":"web","client_auth_method":"none","session_secret":"0123456789abcdef0123456789abcdef"}),
    );
    assert!(defaults.browser.unwrap().refresh_tokens);
    for c in [
        web(json!({})),
        web(json!({"auth_methods":["session"]})),
        web(
            json!({"auth_methods":["bearer","session","authorization_code"],"session_storage":"redis","redis":{"host":"cache.test"}}),
        ),
    ] {
        assert!(c.browser.is_some());
    }
    let reference = "{vault://env/cargo-pkg-name}";
    let c = web(
        json!({"client_id":reference,"session_storage":"redis","redis":{"host":"cache.test","username":reference,"password":reference}}),
    );
    assert_eq!(c.client_id, reference);
    let pool = c.browser.unwrap().store.redis.unwrap();
    assert_eq!(
        pool.settings.username.as_deref(),
        Some(env!("CARGO_PKG_NAME"))
    );
    assert_eq!(
        pool.settings.password.as_deref(),
        Some(env!("CARGO_PKG_NAME"))
    );
    let invalid = json!({"auth_methods":["session"],"client_id":"web","client_auth_method":"none",
        "session_secret":reference,"session_secret_fallbacks":[reference]});
    let errors = Config::parse(&base(invalid), &["http"]).err().unwrap();
    assert!(errors.iter().any(|e| e.path == "config.session_secret"));
    assert!(
        errors
            .iter()
            .any(|e| e.path == "config.session_secret_fallbacks[0]")
    );
    assert!(!format!("{errors:?}").contains(env!("CARGO_PKG_NAME")));
}

fn replay(ctx: &HttpCtx) -> HttpCtx {
    let mut next = context();
    let cookie = ctx
        .response
        .headers
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().split(';').next().unwrap())
        .collect::<Vec<_>>()
        .join("; ");
    next.request
        .headers
        .insert(header::COOKIE, cookie.parse().unwrap());
    next.upstream.headers = next.request.headers.clone();
    next
}

#[tokio::test]
async fn tab_limit_pkce_reserved_params_and_issuer_before_state_consumption() {
    let (url,calls)=server(vec![json!({"issuer":"https://idp.test","authorization_endpoint":"https://idp.test/auth?x=1",
        "token_endpoint":"https://idp.test/token","authorization_response_iss_parameter_supported":true})]).await;
    let c = web(
        json!({"ssl_verify":false,"discovery_url":url,"extra_auth_params":{"state":"fixed","request":"bad","prompt":"login"},
        "provider":"entra","session_cookie_samesite":"None","session_cookie_secure":false}),
    );
    let p = Oidc(Provider::new(c, PluginScope::default(), "tabs").unwrap());
    let store = &p.0.c.browser.as_ref().unwrap().store;
    let mut ctx = context();
    let mut states = Vec::new();
    for i in 1..=4 {
        ctx.request.path = format!("/app/{i}");
        let Flow::Exit(r) = p.access(&mut ctx).await.unwrap() else {
            panic!()
        };
        assert_eq!(r.status, 302);
        let location = r.headers["location"].to_str().unwrap();
        let args = query_args(location);
        assert_eq!(args["prompt"], "login");
        assert_eq!(args["x"], "1");
        assert!(!args.contains_key("request"));
        assert_ne!(args["state"], "fixed");
        states.push(args["state"].clone());
        let set = ctx.response.headers["set-cookie"].to_str().unwrap();
        assert!(
            set.contains("_login=")
                && set.contains("Secure")
                && set.contains("HttpOnly")
                && set.contains("SameSite=None")
        );
        ctx = replay(&ctx);
        let entries = store.pending(&ctx);
        let e = entries.last().unwrap();
        assert_eq!(e["e"], true);
        assert_eq!(e["s"], args["state"]);
        assert_eq!(e["n"], args["nonce"]);
        assert_eq!(e["r"], format!("/app/{i}"));
        assert_ne!(e["n"], e["s"]);
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        assert_eq!(
            args["code_challenge"],
            URL_SAFE_NO_PAD.encode(openssl::sha::sha256(e["v"].as_str().unwrap().as_bytes()))
        );
    }
    let entries = store.pending(&ctx);
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0]["s"], states[1]);
    ctx.request.path = "/a/../%63allback".into();
    for suffix in ["", "&iss=https://wrong", "&error=denied"] {
        ctx.request.raw_query = Some(format!("state={}&code=unused{suffix}", states[1]));
        let Flow::Exit(r) = p.access(&mut ctx).await.unwrap() else {
            panic!()
        };
        assert_eq!(r.status, 401);
        assert!(ctx.response.headers.is_empty());
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let deadline = storage::now() + 60;
    let (a, b) = tokio::join!(
        store.consume(&states[1], deadline),
        store.consume(&states[1], deadline)
    );
    assert_eq!(a, Ok(()));
    assert_eq!(b, Err(Failure::Missing));
    assert_eq!(
        store.consume(&states[2], storage::now()).await,
        Err(Failure::Missing)
    );
}

fn query_args(url: &str) -> std::collections::HashMap<String, String> {
    form_urlencoded::parse(url.split_once('?').unwrap().1.as_bytes())
        .into_owned()
        .collect()
}

#[tokio::test]
async fn configured_logout_parameters_and_local_logout() {
    let (url, _) = server(vec![json!({"issuer":"https://idp.test"})]).await;
    for (extra, location) in [
        (json!({}), None),
        (
            json!({"post_logout_redirect_uri":"https://app.test/bye"}),
            Some("https://app.test/bye"),
        ),
        (
            json!({"end_session_endpoint":"https://idp.test/logout?source=oidc","logout_client_id_param":"app_id","logout_redirect_param":"back","post_logout_redirect_uri":"https://app.test/bye"}),
            Some(
                "https://idp.test/logout?source=oidc&app_id=web&back=https%3A%2F%2Fapp.test%2Fbye",
            ),
        ),
    ] {
        let mut v = extra;
        v["discovery_url"] = json!(url);
        v["ssl_verify"] = false.into();
        let p = Oidc(Provider::new(web(v), PluginScope::default(), "logout").unwrap());
        let mut ctx = context();
        ctx.request.method = Method::POST;
        ctx.request.path = "/logout".into();
        let Flow::Exit(r) = p.access(&mut ctx).await.unwrap() else {
            panic!()
        };
        assert_eq!(
            r.headers.get("location").map(|v| v.to_str().unwrap()),
            location
        );
        assert_eq!(r.headers["cache-control"], "no-store");
        if location.is_none() {
            assert_eq!(
                r.body,
                LocalResponse::message(StatusCode::OK, "Logged out").body
            );
        }
    }
}

#[tokio::test]
async fn logout_clears_browser_cookies_when_session_storage_is_unavailable() {
    let secret = "local test session secret 0123456789";
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            drop(stream);
        }
    });
    let c = web(json!({
        "session_secret": secret,
        "session_storage": "redis",
        "redis": {"host": "127.0.0.1", "port": port, "timeout": 100}
    }));
    let settings = &c.browser.as_ref().unwrap().store.config;
    let name = &settings.name;
    let keys = kyorux_session::Keys::new(secret.as_bytes(), &[]).unwrap();
    let codec = kyorux_session::Codec::new(settings.clone(), keys).unwrap();
    let lid = codec.lid_cookie("sample", storage::now() + 60).unwrap();
    let lid = lid.split_once(';').unwrap().0;
    let mut logout = context();
    logout.request.method = Method::POST;
    logout.request.path = "/logout".into();
    logout.request.headers.insert(
        header::COOKIE,
        format!("{name}=sample; {name}_g=sample; {lid}")
            .parse()
            .unwrap(),
    );
    let p = Oidc(Provider::new(c, PluginScope::default(), "logout").unwrap());
    let Flow::Exit(response) = p.access(&mut logout).await.unwrap() else {
        panic!("logout should return a response");
    };
    server.abort();
    assert_eq!(response.status, 503);
    assert_eq!(response.headers[header::CACHE_CONTROL], "no-store");
    let expirations = logout.response.headers.get_all(header::SET_COOKIE);
    assert_eq!(expirations.iter().count(), 3);
    assert!(
        expirations
            .iter()
            .all(|cookie| cookie.to_str().unwrap().contains("Max-Age=0"))
    );
}

#[tokio::test]
async fn full_logout_dictionary_still_clears_cookies_and_redirects() {
    let mut c = web(json!({"end_session_endpoint":"https://idp.test/logout"}));
    let store = &mut c.browser.as_mut().unwrap().store;
    store.revocations = Arc::new(kyorux_pdk::SharedDict::with_capacity(1));
    let mut ctx = context();
    store
        .create(
            &mut ctx,
            json!({"lid":"full","t":storage::now()}),
            json!({"lid":"full","idr":"hint"}),
        )
        .await
        .unwrap();
    let mut logout = replay(&ctx);
    logout.request.method = Method::POST;
    logout.request.path = "/logout".into();
    let p = Oidc(Provider::new(c, PluginScope::default(), "partial").unwrap());
    let Flow::Exit(response) = p.access(&mut logout).await.unwrap() else {
        panic!()
    };
    assert_eq!(response.status, 302);
    assert_eq!(response.headers["x-kyorux-logout-status"], "partial");
    assert!(
        response.headers[header::LOCATION]
            .to_str()
            .unwrap()
            .starts_with("https://idp.test/logout?")
    );
    assert_eq!(
        logout
            .response
            .headers
            .get_all(header::SET_COOKIE)
            .iter()
            .count(),
        2
    );
}

#[tokio::test]
async fn replacement_ends_every_copy_and_mismatched_grants_never_authenticate() {
    let c = web(json!({}));
    let store = &c.browser.as_ref().unwrap().store;
    let mut ctx = context();
    let mut other = context();
    let mut mismatch = context();
    for (out, lid, grant) in [
        (&mut ctx, "old", "old"),
        (&mut other, "new", "new"),
        (&mut mismatch, "new", "old"),
    ] {
        store
            .create(
                out,
                json!({"lid":lid,"t":storage::now()}),
                json!({"lid":grant,"at":"access"}),
            )
            .await
            .unwrap();
    }
    let mut old = replay(&ctx);
    let new = replay(&other);
    assert!(store.read(&replay(&mismatch)).await.is_err());
    assert!(store.read(&old).await.is_ok());
    let retirement = store.retire(&old).await.unwrap();
    assert_eq!(retirement.tokens().unwrap()["at"], "access");
    store.destroy(&mut old, &retirement, false).await.unwrap();
    assert!(store.read(&replay(&ctx)).await.is_err());
    assert!(store.read(&new).await.is_ok());
}

// Warm up the HTTP and cryptographic paths before timing. No provider I/O in the loop.
#[tokio::test]
#[ignore = "local release microbenchmark"]
async fn oidc_hot_paths() {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
    use kyorux_session::{Codec, Keys, Refresh};
    use openssl::{hash::MessageDigest, pkey::PKey, rsa::Rsa, sign::Signer};
    use std::{hint::black_box, time::Instant};

    const RUNS: u32 = 20_000;
    let rsa = Rsa::generate(2048).unwrap();
    let jwk = json!({"kid":"one", "kty":"RSA", "n":B64.encode(rsa.n().to_vec()), "e":B64.encode(rsa.e().to_vec())});
    let key = PKey::from_rsa(rsa).unwrap();
    let (keys, calls) = server(vec![json!({"keys":[jwk]})]).await;
    let (discovery, reads) =
        server(vec![json!({"issuer":"https://idp.test","jwks_uri":keys})]).await;
    let header = B64.encode(r#"{"alg":"RS256","kid":"one"}"#);
    let claims = B64.encode(json!({"iss":"https://idp.test","aud":"api","sub":"alice","exp":4102444800u64,"scope":"openid profile","groups":["engineering","users"]}).to_string());
    let input = format!("{header}.{claims}");
    let sig = Signer::new(MessageDigest::sha256(), &key)
        .unwrap()
        .sign_oneshot_to_vec(input.as_bytes())
        .unwrap();
    let raw = format!("{input}.{}", B64.encode(sig));
    for ttl in [60, 0] {
        let c = config(json!({"discovery_url":discovery,"ssl_verify":false,"jwt_cache_ttl":ttl}));
        let p = Provider::new(c, PluginScope::default(), "bench").unwrap();
        p.verify(&raw).await.unwrap();
        let start = Instant::now();
        for _ in 0..RUNS {
            black_box(p.verify(black_box(&raw)).await.unwrap());
        }
        println!(
            "bearer jwt_cache_ttl={ttl}: {:?}/op",
            start.elapsed() / RUNS
        );
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(reads.load(Ordering::SeqCst), 1);

    let cfg = web(json!({})).browser.unwrap().store.config;
    let codec = Codec::new(cfg, Keys::new(&[1; 32], &[]).unwrap()).unwrap();
    let now = storage::now();
    let set = codec
        .create(json!({"u":{"id":raw,"lid":"example"}}))
        .save_cookie(now)
        .unwrap();
    let cookies = set[0].split_once(';').unwrap().0;
    let open = || codec.open_cookie(black_box(cookies), now + 90).unwrap();
    assert_eq!(open().refresh().unwrap(), Refresh::Touch);
    let start = Instant::now();
    for _ in 0..RUNS {
        black_box(open().touch(now + 90).unwrap());
    }
    println!("session open + touch: {:?}/op", start.elapsed() / RUNS);
}
