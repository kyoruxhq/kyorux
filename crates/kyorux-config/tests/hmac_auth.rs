use kyorux_config::Config;

#[test]
fn nested_and_flat_hmac_use_the_username_cache_key() {
    let nested = Config::parse(
        r#"
_format_version: '3.0'
consumers:
  - username: alice
    hmacauth_credentials: [{username: client, secret: private, tags: [ops], created_at: 123}]
"#,
    )
    .unwrap();
    let flat = Config::parse(
        r#"
_format_version: '3.0'
consumers: [{username: alice}]
hmacauth_credentials:
  - {consumer: alice, username: client}
  - {consumer: alice, username: other}
"#,
    )
    .unwrap();
    let client = &nested.hmacauth_credentials()[0];
    assert_eq!(
        client.id.to_string(),
        "c2d156ff-a2a2-5ff9-9b5e-f540ecbf108e"
    );
    assert_eq!(client.consumer, nested.consumers()[0].id);
    assert_eq!(client.secret, "private");
    assert_eq!(client.tags.as_deref().unwrap(), ["ops"]);
    assert_eq!(client.created_at, 123);
    assert!(!format!("{nested:?}").contains("private"));
    let generated = flat.hmacauth_credentials();
    assert_eq!(generated[0].id, client.id);
    assert_eq!(generated[0].consumer, client.consumer);
    assert_eq!(generated[0].secret.len(), 32);
    assert_ne!(generated[0].secret, generated[1].secret);
}

#[test]
fn rejects_duplicate_usernames_missing_consumers_and_unknown_fields() {
    let errors = Config::parse(
        r#"
_format_version: '3.0'
consumers:
  - username: alice
    hmacauth_credentials: [{username: client}]
hmacauth_credentials:
  - {username: client, unexpected: true}
  - {consumer: alice, secret: ''}
"#,
    )
    .unwrap_err()
    .to_string();
    for field in ["username", "consumer", "unexpected", "secret"] {
        assert!(errors.contains(field), "{errors}");
    }
}
