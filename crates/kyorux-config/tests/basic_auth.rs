use kyorux_config::{BasicAuthCredential, Config};

// kong/plugins/basic-auth/crypto.lua and spec/03-plugins/10-basic-auth/01-crypto_spec.lua.
#[test]
fn kong_password_digest_vectors() {
    assert_eq!(
        BasicAuthCredential::hash_password("id123", b"pass123"),
        "fc4f9b44781125d2ebd9c08e402d78501c59535b"
    );
    assert_eq!(
        BasicAuthCredential::hash_password("id123", b""),
        "3e4f2f5a1a753783a2c859b649771428fc75d898"
    );
}

// spec/03-plugins/10-basic-auth/05-declarative_spec.lua, with DB-less generated IDs.
#[test]
fn imports_nested_and_flat_credentials_with_kong_ids_and_salted_passwords() {
    let nested = Config::parse(
        r#"
_format_version: '3.0'
consumers:
  - username: bob
    basicauth_credentials:
      - {username: james, password: secret, tags: [ops], created_at: 123}
"#,
    )
    .unwrap();
    let flat = Config::parse(
        r#"
_format_version: '3.0'
consumers: [{username: bob}]
basicauth_credentials:
  - {consumer: bob, username: james, password: secret}
  - {consumer: {id: def4f7d3-9863-5ad2-8fa9-c949bf26f55e}, username: bond, password: MI6}
"#,
    )
    .unwrap();
    let james = &nested.basicauth_credentials()[0];
    let bond = &flat.basicauth_credentials()[1];
    assert_eq!(james.id.to_string(), "1d58d3e9-dad2-5cf9-9dad-8366cf41e07d");
    assert_eq!(james.id, flat.basicauth_credentials()[0].id);
    assert_eq!(bond.id.to_string(), "d449514d-3949-52c3-80e2-1a01a5634a5e");
    assert_eq!(james.consumer, nested.consumers()[0].id);
    assert_eq!(bond.consumer, james.consumer);
    assert_eq!(
        james.password_hash,
        "8fe48dc3e66ec5767137e5c264b0b44e5e878d32"
    );
    assert_eq!(
        james.password_hash,
        flat.basicauth_credentials()[0].password_hash
    );
    assert_eq!(
        bond.password_hash,
        "842faf78f227656e9448a6e8db7c3f67f320f174"
    );
    assert_eq!(james.tags.as_deref().unwrap(), ["ops"]);
    assert_eq!(james.created_at, 123);
}

#[test]
fn preserves_an_imported_digest_with_transform_disabled() {
    let config = Config::parse(
        r#"
_format_version: '3.0'
_transform: false
consumers:
  - username: bob
    basicauth_credentials:
      - id: 22222222-2222-4222-8222-222222222222
        username: bond
        password: 842faf78f227656e9448a6e8db7c3f67f320f174
"#,
    )
    .unwrap();
    let credential = &config.basicauth_credentials()[0];
    assert_eq!(
        credential.id.to_string(),
        "22222222-2222-4222-8222-222222222222"
    );
    assert_eq!(
        credential.password_hash,
        "842faf78f227656e9448a6e8db7c3f67f320f174"
    );
}

#[test]
fn reports_invalid_basic_credentials_at_their_paths() {
    let errors = Config::parse(
        r#"
_format_version: '3.0'
_transform: false
consumers:
  - username: bob
    basicauth_credentials:
      - {consumer: alice, username: james, password: plaintext, tags: ['bad/tag']}
      - {username: '', password: ''}
  - username: alice
basicauth_credentials:
  - {consumer: missing, username: james, id: bad, unexpected: true}
  - {username: bond, password: null}
"#,
    )
    .unwrap_err();
    let paths: Vec<_> = errors.errors().iter().map(|e| e.path.as_str()).collect();
    for path in [
        "consumers[0].basicauth_credentials[0].username",
        "consumers[0].basicauth_credentials[0].consumer",
        "consumers[0].basicauth_credentials[0].password",
        "consumers[0].basicauth_credentials[0].tags[0]",
        "consumers[0].basicauth_credentials[1].username",
        "consumers[0].basicauth_credentials[1].password",
        "basicauth_credentials[0].consumer",
        "basicauth_credentials[0].id",
        "basicauth_credentials[0].password",
        "basicauth_credentials[0].unexpected",
        "basicauth_credentials[1].consumer",
        "basicauth_credentials[1].password",
    ] {
        assert!(paths.contains(&path), "missing {path} in {errors}");
    }
    assert!(!errors.to_string().contains("plaintext"));
}
