use std::path::Path;

use kyorux_config::{Config, Protocol, Uuid};
use serde_json::json;

fn fixture(file: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(file)
}

#[test]
fn nested_entities_and_kong_ids() {
    let config = Config::from_file(fixture("nested.yml")).unwrap();
    let service = &config.services()[0];
    let route = &config.routes()[0];
    let consumer = &config.consumers()[0];
    assert!(!config.transform());
    assert_eq!(
        service.id,
        Uuid::parse_str("995edec0-86bd-564e-8374-a276c5c0c8dc").unwrap()
    );
    assert_eq!(
        route.id,
        Uuid::parse_str("cefd2766-9f99-57ab-beb5-6153771e1d8b").unwrap()
    );
    assert_eq!(
        consumer.id,
        Uuid::parse_str("5f5cf420-0113-51f9-9778-c3ac3840426c").unwrap()
    );
    assert_eq!(route.service, Some(service.id));
    assert_eq!(service.tags.as_deref().unwrap(), ["demo"]);
    assert_eq!(route.methods, ["GET", "PUT"]);

    let plugin = |name| {
        config
            .plugins()
            .iter()
            .find(|plugin| plugin.name == name)
            .unwrap()
    };
    let key_auth = plugin("key-auth");
    assert_eq!(
        key_auth.id,
        Uuid::parse_str("b20835f6-851e-5441-a7a3-385692492dd0").unwrap()
    );
    assert_eq!(key_auth.service, Some(service.id));
    assert_eq!(plugin("request-termination").route, Some(route.id));
    assert_eq!(plugin("rate-limiting").consumer, Some(consumer.id));
    assert_eq!(
        plugin("custom-plugin").config,
        json!({"custom": [1, null, true, {"nested": "value"}]})
    );
    assert_eq!(config.keyauth_credentials().len(), 2);
    for credential in config.keyauth_credentials() {
        assert_eq!(credential.consumer, consumer.id);
    }
    let reloaded = Config::from_file(fixture("nested.yml")).unwrap();
    assert_eq!(
        config.keyauth_credentials()[0].id,
        reloaded.keyauth_credentials()[0].id
    );
    assert_ne!(
        config.keyauth_credentials()[0].id,
        config.keyauth_credentials()[1].id
    );
}

#[test]
fn flat_json_resolves_forward_references_and_preserves_raw_config() {
    let config = Config::from_file(fixture("flat.json")).unwrap();
    let service = &config.services()[0];
    let route = &config.routes()[0];
    let consumer = &config.consumers()[0];
    let plugin = &config.plugins()[0];
    assert_eq!(
        service.id,
        Uuid::parse_str("3b142c14-8ceb-4ae3-9343-acd77663e4eb").unwrap()
    );
    assert_eq!(route.service, Some(service.id));
    assert_eq!(config.routes()[1].service, Some(service.id));
    assert_eq!(config.routes()[2].service, None);
    assert_eq!(plugin.route, Some(route.id));
    assert_eq!(plugin.consumer, Some(consumer.id));
    assert_eq!(plugin.service, Some(service.id));
    assert_eq!(config.keyauth_credentials()[0].consumer, consumer.id);
    assert_eq!(plugin.config, json!({"<<": "literal", "text": "🚀"}));
    assert_eq!(route.headers["X-Region"], ["north", "~*west[0-9]"]);

    let from_string = Config::parse(include_str!("fixtures/flat.json")).unwrap();
    assert_eq!(from_string.plugins()[0].config, plugin.config);
}

#[test]
fn acl_rows_use_kong_cache_key_seeds_and_resolve_consumers() {
    let config = Config::parse(
        r#"
_format_version: '3.0'
consumers:
  - username: member
    id: 11111111-1111-4111-8111-111111111111
    acls:
      - {group: admins, tags: [ops], created_at: 123}
acls:
  - {consumer: member, group: staff}
  - {consumer: 11111111-1111-4111-8111-111111111111, group: uuid}
  - {consumer: {id: 11111111-1111-4111-8111-111111111111}, group: object}
  - {consumer: member, group: explicit, id: 22222222-2222-4222-8222-222222222222}
"#,
    )
    .unwrap();
    assert_eq!(config.acls().len(), 5);
    for (group, id) in [
        ("admins", "1835dacf-8d26-5fc8-8883-cfdfdbe0b502"),
        ("staff", "f95ccad6-28dc-5239-88be-e80407e107f5"),
        ("uuid", "c2b8ef6d-bd2b-5ecc-9e6b-46a9749d7340"),
        ("object", "b35fa612-499f-5fed-84d3-ef50ad0382b4"),
        ("explicit", "22222222-2222-4222-8222-222222222222"),
    ] {
        let acl = config.acls().iter().find(|acl| acl.group == group).unwrap();
        assert_eq!(acl.consumer, config.consumers()[0].id);
        assert_eq!(acl.id, Uuid::parse_str(id).unwrap(), "{group}");
    }
    let admins = config
        .acls()
        .iter()
        .find(|acl| acl.group == "admins")
        .unwrap();
    assert_eq!(admins.tags.as_deref().unwrap(), ["ops"]);
    assert_eq!(admins.created_at, 123);
}

#[test]
fn malformed_acl_config_reports_input_paths() {
    let errors = Config::parse(
        r#"
_format_version: '3.0'
plugins:
  - {name: acl, protocols: [http, tcp], config: {allow: [staff]}}
consumers:
  - username: member
    acls:
      - {consumer: other, group: staff, tags: [5]}
      - {group: staff}
  - username: other
acls:
  - {consumer: missing, group: admins}
  - {group: null, id: no-id}
  - {consumer: member, group: '', unexpected: true}
  - {consumer: {id: bad}, group: admins}
  - {consumer: member, group: staff}
"#,
    )
    .unwrap_err();
    for (path, message) in [
        (
            "plugins[0].protocols[1]",
            "expected one of: grpc, grpcs, http, https",
        ),
        ("consumers[0].acls[0].consumer", "enclosing entity"),
        ("consumers[0].acls[0].tags[0]", "tag"),
        ("consumers[0].acls[1].group", "duplicate ACL group"),
        ("acls[0].consumer", "reference does not match"),
        ("acls[1].consumer", "reference is required"),
        ("acls[1].group", "required field"),
        ("acls[1].id", "hyphenated UUID"),
        ("acls[2].group", "non-empty string"),
        ("acls[2].unexpected", "unknown or unsupported"),
        ("acls[3].consumer.id", "hyphenated UUID"),
    ] {
        assert!(
            errors
                .errors()
                .iter()
                .any(|e| e.path == path && e.message.contains(message)),
            "missing {path}: {message} in {errors}"
        );
    }
}

#[test]
fn defaults_and_url_shorthand_match_the_http_schema() {
    let config = Config::parse(
        r#"
_format_version: "3.0"
services:
  - host: example.test
  - url: "https://[::1]:9443/A%20B;params?x=y#frag"
    host: overridden.test
    path: /overridden
    protocol: http
    port: 10000
  - url: https://EXAMPLE.test
  - url: "//example.test:443/"
  - protocol: https
    host: example.test
routes:
  - paths: [/]
plugins:
  - name: anything
consumers:
  - custom_id: independent
    keyauth_credentials: [{}]
"#,
    )
    .unwrap();
    assert!(config.transform());
    let service = &config.services()[0];
    assert_eq!(service.protocol, Protocol::Http);
    assert_eq!(service.port, 80);
    assert_eq!(service.path, None);
    assert_eq!(service.retries, 5);
    assert_eq!(service.connect_timeout, 60_000);
    assert_eq!(service.write_timeout, 60_000);
    assert_eq!(service.read_timeout, 60_000);
    assert!(service.enabled);
    assert!(service.created_at > 0);
    assert_eq!(service.created_at, service.updated_at);

    let shorthand = &config.services()[1];
    assert_eq!(shorthand.protocol, Protocol::Https);
    assert_eq!(shorthand.host, "::1");
    assert_eq!(shorthand.port, 9443);
    assert_eq!(shorthand.path.as_deref(), Some("/A%20B"));
    assert_eq!(config.services()[2].host, "EXAMPLE.test");
    assert_eq!(config.services()[2].port, 443);
    assert_eq!(config.services()[2].path, None);
    assert_eq!(config.services()[3].protocol, Protocol::Https);
    assert_eq!(config.services()[3].path.as_deref(), Some("/"));
    assert_eq!(config.services()[4].port, 80);

    let route = &config.routes()[0];
    assert_eq!(route.protocols, [Protocol::Http, Protocol::Https]);
    assert!(route.strip_path && route.request_buffering && route.response_buffering);
    assert!(!route.preserve_host);
    assert_eq!(route.https_redirect_status_code, 426);
    assert_eq!(route.regex_priority, 0);
    let plugin = &config.plugins()[0];
    assert!(plugin.enabled);
    assert_eq!(plugin.config, json!({}));
    assert_eq!(
        plugin.protocols,
        [
            Protocol::Grpc,
            Protocol::Grpcs,
            Protocol::Http,
            Protocol::Https
        ]
    );
    assert_eq!(config.keyauth_credentials()[0].key.len(), 32);
}

#[test]
fn grpc_protocol_sets_and_service_fields_match_kong() {
    let config = Config::parse(
        r#"
_format_version: "3.0"
services:
  - url: grpc://backend.test
  - name: secure-rpc
    url: grpcs://backend.test
    routes:
      - {protocols: [grpc, grpcs], snis: [rpc.test], paths: [/rpc]}
"#,
    )
    .unwrap();
    assert_eq!(config.services()[0].protocol, Protocol::Grpc);
    assert_eq!(config.services()[1].protocol, Protocol::Grpcs);
    assert!(
        config
            .services()
            .iter()
            .all(|service| service.port == 80 && service.path.is_none())
    );
    assert_eq!(
        config.routes()[0].protocols,
        [Protocol::Grpc, Protocol::Grpcs]
    );

    let errors = Config::parse(
        r#"
_format_version: "3.0"
services:
  - url: grpc://backend.test/
  - {protocol: grpc, host: backend.test, tls_verify: false, tls_verify_depth: 2}
routes:
  - {protocols: [http, grpc], paths: [/mixed]}
  - {protocols: [grpc], paths: [/clear], snis: [rpc.test]}
"#,
    )
    .unwrap_err();
    for (path, message) in [
        ("services[0].path", "value must be null"),
        ("services[1].tls_verify", "value must be null"),
        ("services[1].tls_verify_depth", "value must be null"),
        (
            "routes[0].protocols",
            "these sets are mutually exclusive: ('http', 'https'), ('grpc', 'grpcs')",
        ),
        (
            "routes[1].snis",
            "'snis' can only be set when 'protocols' is 'grpcs', 'https', 'tls' or 'tls_passthrough'",
        ),
    ] {
        assert!(
            errors
                .errors()
                .iter()
                .any(|e| e.path == path && e.message == message),
            "{errors}"
        );
    }
}

#[test]
fn validates_service_tls_fields() {
    let config = Config::parse(
        "_format_version: '3.0'\nservices:\n  - {url: 'https://example.test', tls_verify: false, tls_verify_depth: 64}\n  - {url: 'http://example.test', tls_verify: null, tls_verify_depth: null, client_certificate: null, ca_certificates: null}\n",
    )
    .unwrap();
    assert_eq!(config.services()[0].tls_verify, Some(false));
    assert_eq!(config.services()[0].tls_verify_depth, Some(64));
    assert_eq!(config.services()[1].tls_verify, None);
    assert_eq!(config.services()[1].tls_verify_depth, None);

    let errors = Config::parse(
        r#"
_format_version: '3.0'
services:
  - {url: 'http://example.test', tls_verify: false, tls_verify_depth: 0}
  - {url: 'https://example.test', tls_verify: 'true', tls_verify_depth: 65}
  - {url: 'https://example.test', tls_verify_depth: -1, ca_certificates: [], client_certificate: {id: '10000000-0000-4000-8000-000000000001'}}
"#,
    )
    .unwrap_err();
    for (path, message) in [
        ("services[0].tls_verify", "must be null"),
        ("services[0].tls_verify_depth", "must be null"),
        ("services[1].tls_verify", "boolean"),
        ("services[1].tls_verify_depth", "between 0 and 64"),
        ("services[2].tls_verify_depth", "between 0 and 64"),
        (
            "services[2].client_certificate.id",
            "reference does not match",
        ),
    ] {
        assert!(
            errors
                .errors()
                .iter()
                .any(|e| e.path == path && e.message.contains(message)),
            "{errors}"
        );
    }
}

#[test]
fn service_ca_list_preserves_empty_and_unset_and_checks_each_reference() {
    let config = Config::parse(
        "_format_version: '3.0'\nservices: [{protocol: grpcs, host: example.test, tls_verify: true, tls_verify_depth: 0, ca_certificates: []}, {protocol: https, host: example.test}]",
    ).unwrap();
    assert_eq!(config.services()[0].tls_verify, Some(true));
    assert_eq!(config.services()[0].tls_verify_depth, Some(0));
    assert_eq!(config.services()[0].ca_certificates, Some(vec![]));
    assert_eq!(config.services()[1].ca_certificates, None);
    let errors = Config::parse(
        "_format_version: '3.0'\nservices: [{protocol: tls, host: example.test, ca_certificates: [10000000-0000-4000-8000-000000000001, invalid]}]",
    ).unwrap_err();
    assert!(
        errors
            .errors()
            .iter()
            .any(|e| e.path == "services[0].ca_certificates[0]" && e.message.contains("reference"))
    );
    assert!(
        errors
            .errors()
            .iter()
            .any(|e| e.path == "services[0].ca_certificates[1]" && e.message.contains("UUID"))
    );
}

#[test]
fn aggregates_errors_with_exact_input_paths() {
    let errors = Config::from_file(fixture("invalid.yml")).unwrap_err();
    let paths: Vec<&str> = errors
        .errors()
        .iter()
        .map(|error| error.path.as_str())
        .collect();
    for path in [
        "vaults[0].prefix",
        "services[0].connect_timeout",
        "services[0].tls_verify",
        "services[0].routes[0].paths[1]",
        "services[0].routes[0].paths[2]",
        "services[0].routes[0].service",
        "services[0].routes[0].unexpected",
        "services[0].plugins[0].name",
        "services[0].plugins[0].route",
        "services[0].plugins[0].consumer.name",
        "services[0].plugins[0].consumer.id",
        "consumers[0]",
        "consumers[0].tags[1]",
        "keyauth_credentials[0].consumer",
        "routes[0].protocols",
        "routes[0].path_handling",
        "routes[0].headers.Host",
    ] {
        assert!(paths.contains(&path), "missing {path} in {errors}");
    }
}

#[test]
fn rejects_duplicate_ids_names_scopes_and_credential_keys() {
    let errors = Config::parse(
        r#"
_format_version: "3.0"
services:
  - {host: example.test, name: api}
  - {host: example.test, name: api}
consumers:
  - id: 05e91a4e-cf7e-4187-a9b9-bc601b562a33
    username: first
    custom_id: same
    keyauth_credentials: [{key: fixture-secret}]
  - id: 05e91a4e-cf7e-4187-a9b9-bc601b562a33
    username: second
    custom_id: same
    keyauth_credentials: [{key: fixture-secret}]
plugins:
  - name: fixture-plugin
  - name: fixture-plugin
"#,
    )
    .unwrap_err();
    let diagnostic = errors.to_string();
    for path in [
        "services[1].name",
        "consumers[1].id",
        "consumers[1].custom_id",
        "plugins[1].name",
        "consumers[1].keyauth_credentials[0].key",
    ] {
        assert!(diagnostic.contains(path), "{diagnostic}");
    }
    assert!(!diagnostic.contains("fixture-secret"));
}

#[test]
fn accepts_anchors_and_merges_with_explicit_values_taking_priority() {
    let config = Config::parse(
        r#"
_format_version: "3.0"
services:
  - &base
    host: example.test
    port: 8080
    plugins:
      - &plugin
        name: custom
        config: {list: [value]}
  - <<: *base
    port: 9090
    plugins: [*plugin]
"#,
    )
    .unwrap();
    assert_eq!(config.services()[1].host, "example.test");
    assert_eq!(config.services()[1].port, 9090);
    assert_ne!(config.services()[0].id, config.services()[1].id);
    assert_eq!(config.plugins()[0].config, config.plugins()[1].config);
    assert_eq!(config.plugins()[1].service, Some(config.services()[1].id));
}

#[test]
fn rejects_invalid_formats_and_non_json_yaml_values() {
    for (input, path) in [
        ("[]", "$"),
        ("_format_version: 3.0", "_format_version"),
        (
            "_format_version: '3.0'\nservices: [{host: example.test, <<: 2}]",
            "services[0][\"<<\"]",
        ),
        (
            "_format_version: '3.0'\nplugins: [{name: demo, config: {bad: .inf}}]",
            "plugins[0].config.bad",
        ),
    ] {
        let errors = Config::parse(input).unwrap_err();
        assert!(
            errors.errors().iter().any(|error| error.path == path),
            "{errors}"
        );
    }
}

#[test]
fn validates_declarative_format_versions_like_kong() {
    for (input, message) in [
        ("{}", "required field missing"),
        ("_format_version: null", "required field missing"),
        ("_format_version: 2.1", "expected a string"),
        ("_format_version: false", "expected a string"),
        ("_format_version: ''", "expected one of: 1.1, 2.1, 3.0"),
        ("_format_version: '1.0'", "expected one of: 1.1, 2.1, 3.0"),
        ("_format_version: '2.0'", "expected one of: 1.1, 2.1, 3.0"),
        ("_format_version: '4.0'", "expected one of: 1.1, 2.1, 3.0"),
    ] {
        let errors = Config::parse(input).unwrap_err();
        let [error] = errors.errors() else {
            panic!("{input}: {errors}");
        };
        assert_eq!(error.path, "_format_version");
        assert_eq!(error.message, message, "{input}");
    }
}

#[test]
fn legacy_export_accepts_cluster_metadata_and_unset_upstream_tls_fields() {
    let input = r#"
_format_version: '1.1'
_format_version: '2.1'
parameters:
  - {key: cluster_id, value: example-cluster, created_at: null}
upstreams:
  - name: example.test
    client_certificate: null
    healthchecks:
      active:
        https_sni: null
"#;
    let config = Config::parse(input).unwrap();
    assert_eq!(config.cluster_id(), Some("example-cluster"));
    assert_eq!(config.upstreams().len(), 1);
    for (field, changed) in [
        ("parameters[0].key", input.replace("cluster_id", "unknown")),
        (
            "upstreams[0].client_certificate",
            input.replace("client_certificate: null", "client_certificate: example"),
        ),
        (
            "upstreams[0].healthchecks.active.https_sni",
            input.replace("https_sni: null", "https_sni: example.test:443"),
        ),
    ] {
        let errors = Config::parse(&changed).unwrap_err();
        assert!(errors.errors().iter().any(|error| error.path == field));
    }
}

#[test]
fn legacy_formats_migrate_flat_and_nested_paths_with_transform_off() {
    for version in ["1.1", "2.1"] {
        let config = Config::parse(&format!(
            r#"
_format_version: '{version}'
_transform: false
routes:
  - name: flat
    paths: ['/simple.1~_-%61', '/x//old/%2e%2E/%41/%2f', '/x/y/..', '/%C3%A9', '/regex.+', '~/literal']
services:
  - name: service
    host: example.test
    routes:
      - name: nested
        paths: ['/x/.+%2e%2d%5e%7b%7d%5c%7c%2f', '/x/[A-Z]+%25%3f', '/x/.+%zz']
"#
        ))
        .unwrap();
        assert!(!config.transform());
        let [flat, nested] = config.routes() else {
            panic!("expected a flat and a nested route");
        };
        assert_eq!(
            flat.paths,
            [
                "/simple.1~_-a",
                "/x/A/%2F",
                "/x/",
                "/é",
                "~/regex.+",
                "~/literal"
            ]
        );
        assert_eq!(
            nested.paths,
            [r"~/x/.+\.\-\^\{\}\\\|%2F", "~/x/[A-Z]+%25%3F", "~/x/.+%zz"]
        );
        assert_eq!(nested.service, Some(config.services()[0].id));
        assert!(nested.strip_path);
        assert_eq!(config.services()[0].port, 80);

        let json = json!({"_format_version": version, "routes": [{"paths": ["/regex.+"]}]});
        assert_eq!(
            Config::parse(&json.to_string()).unwrap().routes()[0].paths,
            ["~/regex.+"]
        );
    }
}

#[test]
fn validates_paths_after_migration_and_leaves_modern_paths_as_written() {
    let modern = Config::parse(
        r#"_format_version: "3.0"
routes: [{paths: ['/regex.+(', '~/regex.+', '~/x/[A-Z]+%2f']}]
"#,
    )
    .unwrap();
    assert_eq!(
        modern.routes()[0].paths,
        ["/regex.+(", "~/regex.+", "~/x/[A-Z]+%2f"]
    );

    for (version, path, message) in [
        ("1.1", "/regex.+(", "missing closing parenthesis"),
        (
            "2.1",
            "/regex[",
            "missing terminating ] for character class",
        ),
        (
            "2.1",
            "~/regex.+",
            "should start with: / (fixed path) or ~/ (regex path)",
        ),
        ("2.1", "/broken/%zz", "invalid url-encoded value: '%zz'"),
        ("3.0", "/foo//bar", "must not have empty segments"),
        (
            "3.0",
            "/foo/%2e%2e/%61/%2f",
            "non-normalized path, consider use '/a/%2F' instead",
        ),
    ] {
        let input = format!(
            "_format_version: '{version}'\nroutes: [{{hosts: [example.test], paths: ['{path}']}}]"
        );
        let errors = Config::parse(&input).unwrap_err();
        let [error] = errors.errors() else {
            panic!("{input}: {errors}");
        };
        assert_eq!(error.path, "routes[0].paths[0]");
        assert!(error.message.contains(message), "{input}: {errors}");
    }
}

#[test]
fn accepts_null_transform_and_empty_declarations() {
    let config = Config::parse(
        r#"
_format_version: "1.1"
_transform: null
services: {}
oauth2_credentials:
vaults: []
routes: [{paths: [/x], snis: {}}]
consumers:
  - username: member
    oauth2_credentials: {}
"#,
    )
    .unwrap();
    assert!(config.transform());
    assert!(config.services().is_empty());
    assert_eq!(config.routes().len(), 1);
    assert_eq!(config.consumers().len(), 1);

    let errors = Config::parse(
        r#"
_format_version: "1.1"
oauth2_credentials: [{name: app}]
vaults: [{name: mocksocket, prefix: example}]
routes: [{paths: [/x], protocols: [http], snis: [example.test]}]
consumers:
  - username: member
    oauth2_credentials: [{redirect_uris: [not-a-uri]}]
"#,
    )
    .unwrap_err();
    for path in [
        "oauth2_credentials[0].consumer",
        "vaults[0].name",
        "routes[0].snis",
        "consumers[0].oauth2_credentials[0].name",
    ] {
        assert!(
            errors.errors().iter().any(|error| error.path == path),
            "{errors}"
        );
    }
}

#[test]
fn validates_named_env_vaults() {
    let parse = |vaults: &str| Config::parse(&format!("_format_version: '1.1'\nvaults:\n{vaults}"));
    let config = parse(
        "- {name: env, prefix: app-env, config: {prefix: APP-}}\n- {name: env, prefix: plain}",
    )
    .unwrap();
    assert_eq!(config.env_vaults()["app-env"].as_deref(), Some("APP-"));
    assert_eq!(config.env_vaults()["plain"], None);

    for (vaults, path) in [
        ("- {name: env, prefix: App}", "vaults[0].prefix"),
        ("- {name: env, prefix: env}", "vaults[0].prefix"),
        (
            "- {name: env, prefix: same}\n- {name: env, prefix: same}",
            "vaults[1].prefix",
        ),
        (
            "- {name: env, prefix: app, config: {prefix: '9'}}",
            "vaults[0].config.prefix",
        ),
        (
            "- {name: env, prefix: app, config: {ttl: 1}}",
            "vaults[0].config.ttl",
        ),
    ] {
        let errors = parse(vaults).unwrap_err();
        assert!(errors.errors().iter().any(|e| e.path == path), "{errors}");
    }
}

#[test]
fn smoke_fixture_from_the_reference_repository_loads_unchanged() {
    let config = Config::from_file(fixture("kong.yml")).unwrap();
    assert_eq!(config.services()[0].port, 65535);
    assert_eq!(config.routes()[0].paths, ["/smoke/health"]);
    assert_eq!(
        config.plugins()[0].config,
        json!({"status_code": 200, "message": "ok"})
    );
}

#[test]
fn plugin_id_objects_distinguish_scopes() {
    let config = Config::parse(
        r#"
_format_version: "3.0"
services:
  - {host: example.test, id: "3b142c14-8ceb-4ae3-9343-acd77663e4eb"}
  - {host: example.test, id: "050e8a65-f67b-48ff-a7df-da4e0ea4f76d"}
plugins:
  - {name: key-auth, service: {id: "3b142c14-8ceb-4ae3-9343-acd77663e4eb"}}
  - {name: key-auth, service: {id: "050e8a65-f67b-48ff-a7df-da4e0ea4f76d"}}
"#,
    )
    .unwrap();
    assert_ne!(config.plugins()[0].id, config.plugins()[1].id);
    assert_eq!(config.plugins()[0].service, Some(config.services()[0].id));
    assert_eq!(config.plugins()[1].service, Some(config.services()[1].id));
}

#[test]
fn generated_ids_match_kong_uuid_v5_seeds() {
    // Expected values computed independently with Python's uuid.uuid5 using
    // Kong's namespace and seeds from declarative_config.lua generate_ids.
    let config = Config::parse(
        r#"
_format_version: "3.0"
services:
  - name: svc
    url: http://example.com
    routes:
      - name: r1
        paths: [/]
consumers:
  - username: bob
    keyauth_credentials:
      - key: kong
"#,
    )
    .unwrap();
    let id = |s: &str| Uuid::parse_str(s).unwrap();
    assert_eq!(
        config.services()[0].id,
        id("b9f04b04-ab65-5e2a-b4c4-f82b7d5b781c")
    );
    assert_eq!(
        config.routes()[0].id,
        id("4726a05a-d550-537e-9fc3-a07c7a1188c7")
    );
    assert_eq!(
        config.consumers()[0].id,
        id("def4f7d3-9863-5ad2-8fa9-c949bf26f55e")
    );
    assert_eq!(
        config.keyauth_credentials()[0].id,
        id("7dd94fcd-7ff7-5f53-8e8e-479f805fd4b0")
    );
}

#[test]
fn jwt_secrets_load_flat_and_nested_with_kong_auto_fields() {
    let input = r#"
_format_version: '3.0'
consumers:
  - username: member
    jwt_secrets:
      - id: 11111111-1111-4111-8111-111111111111
        tags: [one, two, one]
      - key: named
        secret: null
jwt_secrets:
  - consumer: member
    key: issuer
    secret: example-key
    algorithm: HS512
"#;
    let config = Config::parse(input).unwrap();
    let reloaded = Config::parse(input).unwrap();
    let [flat, generated, named] = config.jwt_secrets() else {
        panic!("expected three credentials");
    };
    assert!(
        config
            .jwt_secrets()
            .iter()
            .all(|jwt| jwt.consumer == config.consumers()[0].id)
    );
    assert_eq!(flat.algorithm, "HS512");
    assert_eq!(flat.key.as_deref(), Some("issuer"));
    assert_eq!(flat.id.get_version_num(), 4);
    assert_ne!(flat.id, reloaded.jwt_secrets()[0].id);
    assert_eq!(named.secret, None);
    assert_eq!(generated.algorithm, "HS256");
    assert_eq!(
        generated.id.to_string(),
        "11111111-1111-4111-8111-111111111111"
    );
    assert_eq!(generated.tags.as_deref().unwrap(), ["one", "two"]);
    for value in [
        generated.key.as_deref().unwrap(),
        generated.secret.as_deref().unwrap(),
    ] {
        assert_eq!(value.len(), 32);
        assert!(value.bytes().all(|byte| byte.is_ascii_alphanumeric()));
    }
    assert_ne!(generated.secret, reloaded.jwt_secrets()[1].secret);
}

#[test]
fn invalid_jwt_credentials_report_input_paths() {
    let errors = Config::parse(
        r#"
_format_version: '3.0'
consumers:
  - username: member
    jwt_secrets:
      - key: issuer
        algorithm: ES512
      - key: issuer
        algorithm: none
jwt_secrets:
  - consumer: elsewhere
    algorithm: EdDSA
    rsa_public_key: invalid
  - consumer: member
    algorithm: PS256
"#,
    )
    .unwrap_err();
    let paths: Vec<_> = errors
        .errors()
        .iter()
        .map(|error| error.path.as_str())
        .collect();
    for path in [
        "jwt_secrets[0].consumer",
        "jwt_secrets[0].rsa_public_key",
        "jwt_secrets[1].rsa_public_key",
        "consumers[0].jwt_secrets[0].rsa_public_key",
        "consumers[0].jwt_secrets[1].key",
        "consumers[0].jwt_secrets[1].algorithm",
    ] {
        assert!(paths.contains(&path), "{paths:?}");
    }
}

#[test]
fn router_flavor_validates_route_fields_and_priority() {
    use kyorux_config::RouterFlavor::{Expressions, Traditional, TraditionalCompatible};
    let prefix = "_format_version: '3.0'\nroutes:\n  - name: check\n";
    let parse =
        |fields: &str, flavor| Config::parse_with_flavor(&format!("{prefix}{fields}"), flavor);

    let input = "    expression: 'http.path ^= \"/foo\"'\n    priority: 70368744177663\n";
    let expression = parse(input, Expressions).unwrap();
    assert_eq!(expression.routes()[0].priority, (1 << 46) - 1);
    for flavor in [Traditional, TraditionalCompatible, Expressions] {
        let config = parse("    paths: [/foo]\n    path_handling: v1\n", flavor).unwrap();
        assert_eq!(config.routes()[0].path_handling, "v1");
    }

    for (fields, flavor, field) in [
        (input, Traditional, "expression"),
        (input, TraditionalCompatible, "expression"),
        (
            "    paths: [/foo]\n    priority: 1\n",
            Expressions,
            "priority",
        ),
    ] {
        let error = parse(fields, flavor).unwrap_err();
        assert!(
            error
                .errors()
                .iter()
                .any(|e| e.path == format!("routes[0].{field}")),
            "{error}"
        );
    }
    for (extra, field) in [
        ("    paths: [/foo]\n", "expression"),
        ("    regex_priority: 2\n", "regex_priority"),
    ] {
        assert!(
            parse(&format!("{input}{extra}"), Expressions)
                .unwrap_err()
                .to_string()
                .contains(field)
        );
    }
    assert!(
        parse(
            &input.replace("70368744177663", "70368744177664"),
            Expressions
        )
        .unwrap_err()
        .to_string()
        .contains("priority")
    );
    let bad_expression = "    expression: 'http.unknown == \"a\"'\n";
    assert!(
        parse(bad_expression, Expressions)
            .unwrap_err()
            .to_string()
            .contains("http.unknown")
    );
    for path in [r"~/(a)\1", "~/a(?=b)", "~/(?>ab)"] {
        let fields = format!("    paths: ['{path}']\n");
        assert!(parse(&fields, Traditional).is_ok(), "{path}");
        for flavor in [Expressions, TraditionalCompatible] {
            let error = parse(&fields, flavor).unwrap_err();
            assert!(error.to_string().contains("invalid regex"), "{error}");
        }
    }
    for (path, message) in [
        ("/foo(", r#"missing closing parenthesis in "/foo(""#),
        (
            "/foo**",
            r#"quantifier does not follow a repeatable item in "/foo**""#,
        ),
        (
            "/a{2,1}",
            r#"numbers out of order in {} quantifier in "/a{2,1}" at "}""#,
        ),
    ] {
        let error = parse(&format!("    paths: ['~{path}']\n"), Traditional).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "routes[0].paths[0]: invalid regex: '{path}' (PCRE returned: pcre2_compile() failed: {message})"
            )
        );
    }
}

#[test]
fn http_route_snis_require_a_tls_protocol() {
    let path = |protocols| {
        format!(
            "_format_version: '3.0'\nroutes:\n  - protocols: {protocols}\n    paths: [/match]\n    snis: ['*.example.test.', 'edge.*']\n"
        )
    };
    for protocols in ["[https]", "[http, https]", "[grpcs]", "[grpc, grpcs]"] {
        let cfg = Config::parse(&path(protocols)).unwrap();
        assert_eq!(cfg.routes()[0].snis, ["*.example.test.", "edge.*"]);
    }
    for protocols in ["[http]", "[grpc]"] {
        let err = Config::parse(&path(protocols)).unwrap_err();
        assert!(err.errors().iter().any(|e| e.path == "routes[0].snis"));
    }
}
