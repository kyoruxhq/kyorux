use kyorux_config::{Config, Protocol, RouterFlavor};

#[test]
fn accepts_stream_subschemas_and_urls() {
    for flavor in [
        RouterFlavor::Traditional,
        RouterFlavor::TraditionalCompatible,
        RouterFlavor::Expressions,
    ] {
        let config = Config::parse_with_flavor(
            r#"
_format_version: '3.0'
services:
  - name: packets
    url: 'udp://[::1]:53'
    routes:
      - protocols: [udp, tcp]
        destinations: [{ip: '::1/128', port: 53}]
  - name: transport
    protocol: tls
    host: example.test
    tls_verify: true
    tls_verify_depth: 2
    routes:
      - protocols: [tls]
        snis: [term.example.test]
  - name: passthrough
    url: 'tls_passthrough://example.test:443'
    routes:
      - protocols: [tls_passthrough]
        snis: [pass.example.test]
"#,
            flavor,
        )
        .unwrap();
        assert_eq!(config.services()[0].protocol, Protocol::Udp);
        assert_eq!(config.services()[0].host, "::1");
        assert_eq!(config.services()[0].port, 53);
        assert_eq!(config.services()[1].tls_verify, Some(true));
        assert_eq!(config.services()[2].protocol, Protocol::TlsPassthrough);
    }
}

#[test]
fn matches_oracle_stream_validation_messages() {
    let errors = Config::parse_with_flavor(
        r#"
_format_version: '3.0'
services:
  - {name: bad-udp, host: a.test, protocol: udp, path: '/', tls_verify: true}
routes:
  - {name: missing-match, protocols: [tcp]}
  - {name: mixed, protocols: [tcp, https], sources: [{ip: 0.0.0.0/0}]}
  - {name: bad-tcp, protocols: [tcp], paths: ['/'], snis: [bad.test]}
  - {name: missing-sni, protocols: [tls_passthrough], destinations: [{port: 8000}]}
  - {name: bad-sources, protocols: [udp], sources: [{}, {ip: garbage}, {port: 99999}]}
  - {name: bad-expr, protocols: [udp], expression: 'http.method == "GET"'}
  - name: bad-plugin
    protocols: [tcp]
    destinations: [{port: 8000}]
    plugins: [{name: key-auth, protocols: [tcp]}]
"#,
        RouterFlavor::Expressions,
    )
    .unwrap_err();
    for (path, message) in [
        (
            "services[0]",
            "failed conditional validation given value of field 'protocol'",
        ),
        ("services[0].path", "value must be null"),
        ("services[0].tls_verify", "value must be null"),
        (
            "routes[0]",
            "must set one of 'sources', 'destinations', 'snis', 'expression' when 'protocols' is 'tcp', 'tls' or 'udp'",
        ),
        (
            "routes[1].protocols",
            "these sets are mutually exclusive: ('tcp', 'tls', 'udp'), ('http', 'https')",
        ),
        (
            "routes[2].paths",
            "cannot set 'paths' when 'protocols' is 'tcp', 'tls', 'tls_passthrough' or 'udp'",
        ),
        ("routes[2].snis", "length must be 0"),
        (
            "routes[3]",
            "must set snis when 'protocols' is 'tls_passthrough'",
        ),
        (
            "routes[4].sources[0]",
            "at least one of these fields must be non-empty: 'ip', 'port'",
        ),
        (
            "routes[4].sources[1].ip",
            "invalid ip or cidr range: 'garbage'",
        ),
        (
            "routes[4].sources[2].port",
            "value should be between 0 and 65535",
        ),
        (
            "routes[5]",
            "Router Expression failed validation: Unknown LHS field",
        ),
        (
            "routes[6].plugins[0].protocols[0]",
            "expected one of: grpc, grpcs, http, https",
        ),
    ] {
        assert!(
            errors
                .errors()
                .iter()
                .any(|e| e.path == path && e.message == message),
            "missing {path}: {message}\n{errors}"
        );
    }
}
