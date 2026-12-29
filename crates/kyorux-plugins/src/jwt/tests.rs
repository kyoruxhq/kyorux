//! Cases adapted from spec/03-plugins/16-jwt at cda855a6c.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use http::{HeaderMap, HeaderName};
use kyorux_pdk::{Consumer, MemoryStore, RequestInfo, SharedDicts};
use openssl::{hash::MessageDigest, pkey::PKey, sign::Signer};

use super::*;

const TEST_SECRET: &str = "jwt-unit-fixture";

fn signed(header: &Value, claims: &Value) -> String {
    let alg = match header["alg"].as_str() {
        Some("HS384") => MessageDigest::sha384(),
        Some("HS512") => MessageDigest::sha512(),
        _ => MessageDigest::sha256(),
    };
    let base64 = URL_SAFE_NO_PAD;
    let input = format!(
        "{}.{}",
        base64.encode(header.to_string()),
        base64.encode(claims.to_string())
    );
    let key = PKey::hmac(TEST_SECRET.as_bytes()).unwrap();
    let mut signer = Signer::new(alg, &key).unwrap();
    signer.update(input.as_bytes()).unwrap();
    format!("{input}.{}", base64.encode(signer.sign_to_vec().unwrap()))
}

fn stock_token() -> String {
    signed(
        &json!({"alg": "HS256"}),
        &json!({"iss": "issuer", "exp": 4102444800u64}),
    )
}

fn ctx(query: Option<&str>, headers: &[(&str, &str)]) -> HttpCtx {
    let mut store = MemoryStore::new();
    for (id, name) in [("owner", "alice"), ("guest-id", "guest")] {
        store.insert(
            "consumers",
            json!({"id": id, "username": name}),
            &["username"],
        );
    }
    store.insert(
        "jwt_secrets",
        json!({"id": "cred", "key": "issuer", "secret": TEST_SECRET, "algorithm": "HS256", "consumer": {"id": "owner"}}),
        &["key"],
    );
    let mut map = HeaderMap::new();
    for (name, value) in headers {
        map.append(
            HeaderName::from_bytes(name.as_bytes()).unwrap(),
            value.parse().unwrap(),
        );
    }
    HttpCtx::new(
        RequestInfo {
            method: Method::GET,
            scheme: "http".into(),
            host: "jwt.test".into(),
            path: "/request".into(),
            raw_query: query.map(str::to_owned),
            headers: map,
            client_ip: "127.0.0.1".parse().unwrap(),
        },
        Arc::new(store),
        Arc::new(SharedDicts::new()),
    )
}

fn plugin(config: Value, profile: DefaultsProfile) -> Arc<dyn PluginInstance> {
    JwtFactory::new(profile)
        .build(&config, PluginScope::default())
        .unwrap_or_else(|errors| panic!("{errors:?}"))
}

#[test]
fn schema_rejects_bad_expiration_and_unknown_fields() {
    let factory = JwtFactory::new(DefaultsProfile::Kong);
    assert_eq!(factory.priority(), 1450);
    assert_eq!(factory.version(), "3.9.4");
    assert!(factory.no_consumer());

    let validate = |config| factory.build(&config, PluginScope::default());
    assert!(
        validate(json!({"maximum_expiration": 60.5, "claims_to_verify": ["exp", "nbf"]})).is_ok()
    );
    for (config, path) in [
        (
            json!({"maximum_expiration": -1}),
            "config.maximum_expiration",
        ),
        (
            json!({"maximum_expiration": 31536001}),
            "config.maximum_expiration",
        ),
        (json!({"maximum_expiration": 60}), "config.claims_to_verify"),
        (
            json!({"claims_to_verify": ["iat"]}),
            "config.claims_to_verify[0]",
        ),
        (json!({"run_on_preflight": null}), "config.run_on_preflight"),
        (json!({"hide_credentials": true}), "config.hide_credentials"),
        (json!({"leeway": 30}), "config.leeway"),
    ] {
        let errors = validate(config).err().unwrap();
        assert_eq!(errors[0].path, path, "{errors:?}");
    }
}

#[test]
fn parser_ignores_typ_and_checks_hmac_for_each_digest() {
    for alg in ["HS256", "HS384", "HS512"] {
        for header in [json!({"alg": alg}), json!({"alg": alg, "typ": "jwt"})] {
            let raw = signed(&header, &json!({"iss": "issuer"}));
            let token = Token::parse(raw.as_bytes()).unwrap();
            assert!(token.verify(&json!({"secret": TEST_SECRET}), false).is_ok());
            assert_eq!(
                token.verify(&json!({"secret": "different"}), false),
                Err("Invalid signature")
            );
            let encoded = URL_SAFE_NO_PAD.encode(TEST_SECRET);
            assert!(token.verify(&json!({"secret": encoded}), true).is_ok());
        }
    }
    assert_eq!(Token::parse(b"bad.token").err(), Some("invalid JSON"));
    let invalid_alg = signed(&json!({"alg": "none"}), &json!({}));
    assert_eq!(
        Token::parse(invalid_alg.as_bytes()).err(),
        Some("invalid alg")
    );
    let raw = stock_token();
    let (message, _) = raw.rsplit_once('.').unwrap();
    assert_eq!(
        Token::parse(message.as_bytes()).err(),
        Some("invalid signature")
    );
    let bad_signature = format!("{message}.#");
    assert_eq!(
        Token::parse(bad_signature.as_bytes()).err(),
        Some("invalid signature")
    );
}

#[test]
fn time_checks_use_numeric_dates_and_zero_leeway() {
    let verify = |claims, maximum_expiration| {
        let raw = signed(&json!({"alg": "HS256"}), &claims);
        Token::parse(raw.as_bytes())
            .unwrap()
            .verify_claims(true, true, maximum_expiration, 100.0)
    };
    assert_eq!(
        verify(json!({"exp": 100, "nbf": 101}), 0.0),
        Err(json!({"exp": "token expired", "nbf": "token not valid yet"}))
    );
    assert_eq!(
        verify(json!({"exp": "101"}), 0.0),
        Err(json!({"exp": "must be a number", "nbf": "must be a number"}))
    );
    assert!(verify(json!({"exp": 100.1, "nbf": 100}), 0.0).is_ok());
    assert!(verify(json!({"exp": 160.5, "nbf": 99}), 60.5).is_ok());
    assert_eq!(
        verify(json!({"exp": 160.6, "nbf": 99}), 60.5),
        Err(json!({"exp": "exceeds maximum allowed expiration"}))
    );
}

#[tokio::test]
async fn successful_authentication_sets_identity_and_trusted_context() {
    let token = stock_token();
    let bearer = format!("Bearer {token}");
    let query = format!("jwt={token}&jwt={token}&jwt=");
    let mut ctx = ctx(
        Some(&query),
        &[
            ("authorization", &bearer),
            ("authorization", &bearer),
            ("x-anonymous-consumer", "true"),
            ("x-consumer-custom-id", "fake"),
        ],
    );
    let jwt = plugin(json!({}), DefaultsProfile::Kong);
    assert!(matches!(
        jwt.access(&mut ctx).await.unwrap(),
        Flow::Continue
    ));
    assert_eq!(ctx.client.credential().unwrap().id, "cred");
    assert_eq!(ctx.upstream.headers["x-credential-identifier"], "issuer");
    assert!(!ctx.upstream.headers.contains_key("x-anonymous-consumer"));
    assert!(!ctx.upstream.headers.contains_key("x-consumer-custom-id"));
    assert_eq!(
        ctx.upstream.headers.get_all("authorization").iter().count(),
        2
    );
    assert_eq!(ctx.upstream.raw_query.as_deref(), Some(query.as_str()));
    assert_eq!(
        ctx.shared.get::<AuthenticatedJwtToken>().unwrap().0,
        token.as_bytes()
    );
}

#[tokio::test]
async fn anonymous_fallback_skips_existing_credentials_only_in_or_mode() {
    let jwt = plugin(json!({"anonymous": "guest"}), DefaultsProfile::Kyorux);
    let mut request = ctx(None, &[("x-credential-identifier", "fake")]);
    assert!(matches!(
        jwt.access(&mut request).await.unwrap(),
        Flow::Continue
    ));
    assert_eq!(
        request.client.consumer().unwrap().username.as_deref(),
        Some("guest")
    );
    assert_eq!(request.upstream.headers["x-anonymous-consumer"], "true");
    assert!(
        !request
            .upstream
            .headers
            .contains_key("x-credential-identifier")
    );

    let prior = Credential {
        id: "prior".into(),
        consumer_id: Some("owner".into()),
    };
    request.client.authenticate(
        Some(Consumer {
            id: "owner".into(),
            username: Some("alice".into()),
            custom_id: None,
        }),
        Some(prior),
    );
    assert!(matches!(
        jwt.access(&mut request).await.unwrap(),
        Flow::Continue
    ));
    assert_eq!(request.client.credential().unwrap().id, "prior");
    let and = plugin(json!({"realm": "unit"}), DefaultsProfile::Kyorux);
    let Flow::Exit(response) = and.access(&mut request).await.unwrap() else {
        panic!("logical AND must validate its own credential");
    };
    let (status, headers, body) = response.render(["text/plain"], "rid");
    assert_eq!(status, 401);
    assert_eq!(headers["www-authenticate"], "Bearer realm=\"unit\"");
    assert_eq!(body, r#"{"message":"Unauthorized"}"#);
}

#[tokio::test]
async fn missing_anonymous_consumer_has_kongs_error() {
    let jwt = plugin(json!({"anonymous": "missing"}), DefaultsProfile::Kyorux);
    let Flow::Exit(response) = jwt.access(&mut ctx(None, &[])).await.unwrap() else {
        panic!("expected an anonymous consumer error");
    };
    let (status, headers, body) = response.render([], "rid");
    assert_eq!(status, 500);
    assert!(!headers.contains_key("www-authenticate"));
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["message"],
        "anonymous consumer missing is configured but doesn't exist"
    );
}

#[tokio::test]
async fn repeated_sources_with_another_token_are_rejected() {
    let token = stock_token();
    let bearer = format!("Bearer {token}");
    let jwt = plugin(
        json!({"cookie_names": ["session"], "uri_param_names": ["jwt"]}),
        DefaultsProfile::Kong,
    );
    let valid = format!("session={token}");
    let same_header = format!("{valid}; Session=forged");
    let far_query = format!("jwt={token}{}&jwt=forged", "&a=1".repeat(150));
    let mut headers = vec![("x-fill", "v"); 100];
    headers.push(("authorization", "Bearer forged"));
    let auth = |a: &str, b: &str| ctx(None, &[("authorization", a), ("authorization", b)]);

    for mut request in [
        ctx(None, &[("cookie", &valid), ("cookie", "session=forged")]),
        ctx(None, &[("cookie", &same_header)]),
        auth(&bearer, "Bearer forged"),
        auth("Basic other", &bearer),
        auth(&bearer, "BEARER forged"),
        auth(&bearer, &token),
        ctx(Some(&far_query), &[]),
        ctx(Some(&format!("jwt={token}")), &headers),
    ] {
        let Flow::Exit(response) = jwt.access(&mut request).await.unwrap() else {
            panic!("expected conflicting tokens to be rejected");
        };
        let (status, _, body) = response.render([], "rid");
        assert_eq!(status, 401);
        assert_eq!(body, r#"{"message":"Multiple tokens provided"}"#);
        assert!(request.client.credential().is_none());
    }
}

#[tokio::test]
async fn identical_and_empty_cookies_do_not_conflict() {
    let jwt = plugin(json!({"cookie_names": ["session"]}), DefaultsProfile::Kong);
    let valid = format!("session={}", stock_token());
    let mut request = ctx(
        None,
        &[
            ("cookie", "session="),
            ("cookie", &valid),
            ("cookie", &valid),
        ],
    );
    assert!(matches!(
        jwt.access(&mut request).await.unwrap(),
        Flow::Continue
    ));
    assert!(request.client.credential().is_some());
}
