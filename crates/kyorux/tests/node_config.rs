use std::io::{Read, Write};
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::thread;
use std::time::Duration;

use kyorux_test_support::{
    EPHEMERAL, EPHEMERAL_V6, Gateway, Listen, connect, listen_tcp, serve_command,
};
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};

const TIMEOUT: Duration = Duration::from_secs(5);
const BIN: &str = env!("CARGO_BIN_EXE_kyorux");

fn command() -> Command {
    kyorux_test_support::command(BIN)
}

fn get(mut stream: impl Read + Write, path: &str) -> String {
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    raw
}

#[test]
fn stalled_upload_closes_without_an_upstream_timeout_page() {
    let upstream = listen_tcp("127.0.0.1");
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("kong.yml");
    std::fs::write(
        &file,
        format!(
            "_format_version: '3.0'\nservices:\n- name: upstream\n  url: http://{}\n  routes:\n  - paths: [/]\n",
            upstream.local_addr().unwrap()
        ),
    )
    .unwrap();
    let gateway = Gateway::start(
        serve_command(BIN, &[Listen::Http])
            .arg("--config")
            .arg(file)
            .args(["--listen", EPHEMERAL])
            .env("KONG_NGINX_PROXY_CLIENT_BODY_TIMEOUT", "1s"),
    );
    let mut client = connect(gateway.addr("proxy"), TIMEOUT);
    client
        .write_all(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\n\r\nx")
        .unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).unwrap();
    assert!(response.is_empty(), "{response:?}");
}

#[test]
fn check_and_serve_from_kong_conf() {
    let dir = tempfile::tempdir().unwrap();
    let conf = dir.path().join("kong.conf");
    let document = dir.path().join("kong.yml");
    std::fs::write(
        &document,
        r#"
_format_version: '3.0'
routes:
  - name: from-file
    paths: [/configured]
    plugins:
      - name: request-termination
        config: {status_code: 418, message: from kong.conf}
"#,
    )
    .unwrap();

    let listeners =
        format!("{EPHEMERAL} reuseport backlog=64, {EPHEMERAL_V6} ssl http2 reuseport backlog=64");
    std::fs::write(
        &conf,
        format!(
            r#"
database = postgres
declarative_config = {} # File paths are relative to the process.
proxy_listen = invalid
admin_listen = {EPHEMERAL} backlog=32
status_listen = {EPHEMERAL} backlog=32
nginx_worker_processes = 1
headers = bogus
ssl_session_timeout = 1h 30m
mem_cache_size = 8m
"#,
            document.display()
        ),
    )
    .unwrap();

    let mut check = command();
    check
        .args(["config", "check", "--conf"])
        .arg(&conf)
        .env("KONG_DATABASE", "off")
        .env("KONG_PROXY_LISTEN", &listeners)
        .env("KONG_HEADERS", "invalid from env")
        .args(["--headers", "off"]);
    let output = check.output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let output = String::from_utf8(output.stdout).unwrap();
    assert!(
        output.contains("Info:") && output.contains("ssl_session_timeout"),
        "{output}"
    );

    let gateway = Gateway::start(
        serve_command(
            BIN,
            &[Listen::Http, Listen::Https, Listen::Admin, Listen::Status],
        )
        .args(["--conf"])
        .arg(&conf)
        .env("KONG_DATABASE", "off")
        .env("KONG_PROXY_LISTEN", listeners)
        .env("KONG_HEADERS", "X-Kong-Request-Id"),
    );
    let reply = get(connect(gateway.addr("proxy"), TIMEOUT), "/configured");
    assert!(reply.starts_with("HTTP/1.1 418"), "{reply}");
    assert!(
        reply
            .to_ascii_lowercase()
            .contains("\r\nx-kong-request-id: "),
        "{reply}"
    );
    assert!(reply.contains("from kong.conf"), "{reply}");
    let status_reply = get(connect(gateway.addr("status"), TIMEOUT), "/status/ready");
    assert!(status_reply.starts_with("HTTP/1.1 200"), "{status_reply}");
    let admin_reply = get(connect(gateway.addr("admin"), TIMEOUT), "/config");
    assert!(admin_reply.starts_with("HTTP/1.1 200"), "{admin_reply}");
    assert!(admin_reply.contains("_format_version"), "{admin_reply}");

    let mut connector = SslConnector::builder(SslMethod::tls_client()).unwrap();
    connector.set_verify(SslVerifyMode::NONE);
    connector.set_alpn_protos(b"\x02h2\x08http/1.1").unwrap();
    let tls = connector
        .build()
        .connect("localhost", connect(gateway.addr("proxy_tls"), TIMEOUT))
        .unwrap();
    assert_eq!(tls.ssl().selected_alpn_protocol(), Some(b"h2".as_slice()));

    let logs = gateway.stderr();
    let warning = "ssl_session_timeout";
    assert_eq!(logs.matches(warning).count(), 1, "{logs}");
}

#[test]
fn check_rejects_kong_node_errors_by_property() {
    let dir = tempfile::tempdir().unwrap();
    let conf = dir.path().join("kong.conf");
    for (line, diagnostic) in [
        (
            "router_flavor = \"expressions\"",
            "router_flavor has an invalid value: '\"expressions\"'",
        ),
        (
            "nginx_http_client_max_body_size = 1g",
            "nginx_http_client_max_body_size",
        ),
        (
            "nginx_admin_client_max_body_size = -1",
            "nginx_admin_client_max_body_size",
        ),
        (
            "nginx_proxy_client_max_body_size = 1.5m",
            "nginx_proxy_client_max_body_size",
        ),
        (
            "nginx_proxy_ssl_protocols = TLSv1.4",
            "nginx_proxy_ssl_protocols",
        ),
        (
            "ssl_cipher_suite = custom\nssl_ciphers = INVALID",
            "ssl_ciphers",
        ),
        ("headers = off, BOGUS", "headers: invalid entry 'BOGUS'"),
        ("dns_order = PTR", "dns_order: invalid entry 'PTR'"),
        (
            "upstream_keepalive_idle_timeout = -1",
            "upstream_keepalive_idle_timeout must be 0 or greater",
        ),
        (
            "proxy_listen = 127.0.0.1:8810 ssl\nssl_cert = missing",
            "ssl_cert_key must be specified",
        ),
        (
            "proxy_listen = off\nstream_listen = 127.0.0.1:8810 ssl\nssl_cert = missing",
            "ssl_cert_key must be specified",
        ),
        (
            "stream_listen = 127.0.0.1:8810 udp backlog=32",
            "\"backlog\" parameter is incompatible with \"udp\"",
        ),
        (
            "port_maps = 0:80",
            "invalid port mapping (`port_maps`): 0:80",
        ),
    ] {
        std::fs::write(&conf, format!("database = off\n{line}\n")).unwrap();
        let output = command()
            .args(["config", "check", "-c"])
            .arg(&conf)
            .output()
            .unwrap();
        assert!(!output.status.success(), "accepted {line}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(diagnostic), "{stderr}");
    }
}

#[test]
fn check_validates_postgres_settings_without_connecting() {
    let dir = tempfile::tempdir().unwrap();
    let conf = dir.path().join("kong.conf");
    for (properties, error) in [
        ("pg_port = 70000", Some("pg_port: expected a port")),
        (
            "pg_max_concurrent_queries = 0.1",
            Some("pg_max_concurrent_queries must be an integer greater than 0"),
        ),
        (
            "pg_ro_keepalive_timeout = -1",
            Some("pg_ro_keepalive_timeout must be greater than 0"),
        ),
        (
            "pg_unknown = on",
            Some("pg_unknown: unsupported PostgreSQL property"),
        ),
        ("db_cache_ttl = -1", Some("db_cache_ttl must be >= 0")),
        ("pg_ro_host = absent.test\ndb_update_frequency = 0.2", None),
    ] {
        std::fs::write(&conf, format!("database = postgres\n{properties}\n")).unwrap();
        let output = command()
            .args(["config", "check", "-c"])
            .arg(&conf)
            .output()
            .unwrap();
        if let Some(error) = error {
            assert!(!output.status.success());
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(stderr.contains(error), "{stderr}");
        } else {
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(output.stdout, b"OK\n");
        }
    }
}

#[test]
fn stream_listener_precedence() {
    let dir = tempfile::tempdir().unwrap();
    let conf = dir.path().join("kong.conf");
    for (file, env, cli, valid) in [
        ("", None, None, true),
        (
            "stream_listen = 127.0.0.1:8810 udp reuseport",
            None,
            None,
            true,
        ),
        ("stream_listen = invalid", None, None, false),
        ("stream_listen = 127.0.0.1:0", None, None, false),
        (
            "stream_listen = invalid",
            Some("127.0.0.1:8810 ssl"),
            None,
            true,
        ),
        ("stream_listen = off", Some("invalid"), Some("off"), true),
    ] {
        std::fs::write(&conf, format!("database = off\n{file}\n")).unwrap();
        let mut check = command();
        check.args(["config", "check", "--conf"]).arg(&conf);
        if let Some(value) = env {
            check.env("KONG_STREAM_LISTEN", value);
        }
        if let Some(value) = cli {
            check.args(["--stream-listen", value]);
        }
        let output = check.output().unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.success(), valid, "{file}: {stdout}{stderr}");
        if valid {
            assert_eq!(stdout, "OK\n");
        } else {
            assert!(stderr.contains("stream_listen"), "{stderr}");
        }
    }
}

#[test]
fn stream_proxy_protocol_uses_node_trusted_ips() {
    let dir = tempfile::tempdir().unwrap();
    let conf = dir.path().join("kong.conf");
    let document = dir.path().join("kong.yml");
    let upstream = listen_tcp("127.0.0.1");
    let target = upstream.local_addr().unwrap();
    std::fs::write(
        &conf,
        format!(
            "database = off\nproxy_listen = off\nadmin_listen = off\nstatus_listen = off\n\
             stream_listen = off\ntrusted_ips = 127.0.0.1/32\ndeclarative_config = {}\n",
            document.display()
        ),
    )
    .unwrap();
    std::fs::write(
        &document,
        format!(
            "_format_version: '3.0'\nservices:\n  - name: echo\n    url: tcp://{target}\n    routes:\n      \
             - name: trusted\n        protocols: [tcp]\n        sources: [{{ip: 192.0.2.1}}]\n"
        ),
    )
    .unwrap();
    let echo = thread::spawn(move || {
        let (mut socket, _) = upstream.accept().unwrap();
        socket.set_read_timeout(Some(TIMEOUT)).unwrap();
        let mut payload = [0; 4];
        socket.read_exact(&mut payload).unwrap();
        socket.write_all(&payload).unwrap();
    });
    let gateway = Gateway::start(
        serve_command(BIN, &[Listen::Stream])
            .arg("--conf")
            .arg(&conf)
            .env(
                "KONG_STREAM_LISTEN",
                format!("{EPHEMERAL} proxy_protocol reuseport backlog=32"),
            ),
    );
    let listen = gateway.addr("stream");
    let mut client = connect(listen, TIMEOUT);
    write!(
        client,
        "PROXY TCP4 192.0.2.1 127.0.0.1 12345 {}\r\nping",
        listen.port()
    )
    .unwrap();
    let mut payload = [0; 4];
    client.read_exact(&mut payload).unwrap();
    assert_eq!(&payload, b"ping");
    echo.join().unwrap();
}

#[test]
fn router_flavor_precedence() {
    let dir = tempfile::tempdir().unwrap();
    let conf = dir.path().join("kong.conf");
    let document = dir.path().join("kong.yml");
    let check = |file, env, cli| {
        std::fs::write(&conf, format!("database = off\n{file}\n")).unwrap();
        let mut check = command();
        check
            .args(["config", "check", "--conf"])
            .arg(&conf)
            .arg("--file")
            .arg(&document);
        if let Some(flavor) = env {
            check.env("KONG_ROUTER_FLAVOR", flavor);
        }
        if let Some(flavor) = cli {
            check.args(["--router-flavor", flavor]);
        }
        check.output().unwrap()
    };

    std::fs::write(
        &document,
        // Only the traditional router supports lookaround.
        "_format_version: '3.0'\nroutes: [{name: app, paths: ['~/app(?!x)']}]\n",
    )
    .unwrap();
    assert!(!check("", None, None).status.success());
    assert!(
        check("router_flavor = traditional", None, None)
            .status
            .success()
    );

    std::fs::write(
        &document,
        "_format_version: '3.0'\nroutes: [{name: app, expression: 'http.path == \"/app\"'}]\n",
    )
    .unwrap();
    let file = "router_flavor = traditional";
    assert!(check(file, Some("expressions"), None).status.success());
    assert!(
        check(file, Some("invalid"), Some("expressions"))
            .status
            .success()
    );
    assert!(
        !check(file, Some("expressions"), Some("traditional"))
            .status
            .success()
    );
}

#[test]
fn vault_diagnostics_hide_resolved_values() {
    let dir = tempfile::tempdir().unwrap();
    let conf = dir.path().join("kong.conf");
    let secret = "vault-diagnostic-fixture-value";
    let run = |args: &[&str]| {
        command()
            .args(args)
            .arg("--conf")
            .arg(&conf)
            .env("KONG_VAULT_ENV_PREFIX", "NODE_")
            .env("KONG_PROXY_ERROR_LOG", "/dev/stdout")
            .env("NODE_FIXTURE", secret)
            .output()
            .unwrap()
    };

    std::fs::write(
        &conf,
        "database = off\nvaults = bundled\nvault_env_prefix = FILE_\nrouter_flavor = {vault://env/fixture}\n",
    )
    .unwrap();
    let invalid_flavor = run(&["config", "check"]);
    assert!(!invalid_flavor.status.success());
    let stderr = String::from_utf8_lossy(&invalid_flavor.stderr);
    assert!(stderr.contains("router_flavor has an invalid value: '[redacted]'"));
    assert!(!stderr.contains(secret));

    std::fs::write(
        &conf,
        "database = off\nproxy_listen = off\nadmin_listen = off\nstatus_listen = off\nstream_listen = off\ndeclarative_config = {vault://env/fixture}\n",
    )
    .unwrap();
    let missing_file = run(&["serve"]);
    assert!(!missing_file.status.success());
    let stdout = String::from_utf8_lossy(&missing_file.stdout);
    assert!(stdout.contains("could not read configuration"));
    assert!(stdout.contains("[redacted]"));
    assert!(!stdout.contains(secret));
    assert!(!String::from_utf8_lossy(&missing_file.stderr).contains(secret));
}

#[test]
fn disabling_env_rejects_named_vaults() {
    let dir = tempfile::tempdir().unwrap();
    let conf = dir.path().join("kong.conf");
    let document = dir.path().join("kong.yml");
    std::fs::write(&conf, "database = off\nvaults = off\n").unwrap();
    std::fs::write(
        &document,
        "_format_version: '3.0'\nvaults: [{name: env, prefix: app-env, config: {prefix: APP_}}]\n",
    )
    .unwrap();
    let output = command()
        .args(["config", "check", "--conf"])
        .arg(&conf)
        .arg("--file")
        .arg(&document)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("vaults.app-env.name: vault 'env' is not enabled")
    );
}

#[test]
fn listener_protocols_override_the_named_suite() {
    use openssl::ssl::SslVersion;
    let dir = tempfile::tempdir_in(".").unwrap();
    let config = dir.path().join("routes.yml");
    std::fs::write(&config, "_format_version: '3.0'\nservices:\n- name: tcp\n  url: tcp://127.0.0.1:1\n  routes:\n  - protocols: [tls]\n    snis: [localhost]\n").unwrap();
    let tls = format!("{EPHEMERAL} ssl");
    let gateway = Gateway::start(
        serve_command(
            BIN,
            &[Listen::Https, Listen::Admin, Listen::Status, Listen::Stream],
        )
        .args(["--config"])
        .arg(&config)
        .env("KONG_DATABASE", "off")
        .env("KONG_NGINX_WORKER_PROCESSES", "1")
        .env("KONG_SSL_CIPHER_SUITE", "modern")
        .env("KONG_NGINX_HTTP_SSL_PROTOCOLS", "TLSv1.2")
        .env("KONG_NGINX_HTTP_SSL_CIPHERS", "AES128-SHA")
        .env("KONG_NGINX_ADMIN_SSL_PROTOCOLS", "TLSv1.2")
        .env("KONG_NGINX_SPROXY_SSL_PROTOCOLS", "TLSv1.2")
        .env("KONG_ADMIN_LISTEN", &tls)
        .env("KONG_STATUS_LISTEN", &tls)
        .env("KONG_STREAM_LISTEN", &tls)
        .env("KONG_PROXY_LISTEN", &tls),
    );
    for (listener, permitted) in [
        ("proxy_tls", SslVersion::TLS1_3),
        ("admin", SslVersion::TLS1_2),
        ("status", SslVersion::TLS1_3),
        ("stream", SslVersion::TLS1_2),
    ] {
        for version in [SslVersion::TLS1_2, SslVersion::TLS1_3] {
            let mut connector = SslConnector::builder(SslMethod::tls_client()).unwrap();
            connector.set_verify(SslVerifyMode::NONE);
            connector
                .set_cipher_list("ECDHE-RSA-AES128-GCM-SHA256:AES128-SHA")
                .unwrap();
            connector.set_min_proto_version(Some(version)).unwrap();
            connector.set_max_proto_version(Some(version)).unwrap();
            let result = connector
                .build()
                .connect("localhost", connect(gateway.addr(listener), TIMEOUT));
            assert_eq!(
                result.is_ok(),
                version == permitted,
                "{listener}: {result:?}"
            );
            if listener == "admin" && version == SslVersion::TLS1_2 {
                assert_eq!(
                    result.unwrap().ssl().current_cipher().unwrap().name(),
                    "AES128-SHA"
                );
            }
        }
    }
}

#[test]
fn node_security_diagnostics_are_individual_and_redacted() {
    for args in [&["config", "check", "--conf"][..], &["check"][..]] {
        let dir = tempfile::tempdir_in(".").unwrap();
        let conf = dir.path().join("kong.conf");
        std::fs::write(&conf, "database = off\nnginx_main_user = kong\nnginx_proxy_limit_req = zone=example\nnginx_http_unsupported = hidden\nrequest_debug_token = secret-value\n").unwrap();
        let mut check = command();
        if args == ["check"] {
            check.arg0("kong");
        }
        let result = check.args(args).arg(&conf).output().unwrap();
        assert!(result.status.success(), "{result:?}");
        let output = String::from_utf8(result.stdout).unwrap();
        assert!(!output.contains("secret-value"));
        assert!(
            output
                .lines()
                .any(|line| line.starts_with("Info:") && line.contains("nginx_main_user"))
        );
        for name in [
            "nginx_proxy_limit_req",
            "nginx_http_unsupported",
            "request_debug_token",
        ] {
            assert!(
                output
                    .lines()
                    .any(|line| line.starts_with("Warning:") && line.contains(name)),
                "{output}"
            );
        }
    }
}

#[test]
fn oversized_streaming_upload_never_finishes_upstream() {
    let backend = listen_tcp("127.0.0.1");
    let dir = tempfile::tempdir_in(".").unwrap();
    let config = dir.path().join("routes.yml");
    std::fs::write(&config, format!("_format_version: '3.0'\nservices:\n- name: echo\n  url: http://{}\n  routes:\n  - paths: [/]\n    request_buffering: false\n", backend.local_addr().unwrap())).unwrap();
    let gateway = Gateway::start(
        serve_command(BIN, &[Listen::Http])
            .args(["--config"])
            .arg(&config)
            .env("KONG_DATABASE", "off")
            .env("KONG_NGINX_WORKER_PROCESSES", "1")
            .env("KONG_NGINX_PROXY_CLIENT_MAX_BODY_SIZE", "4")
            .env("KONG_PROXY_LISTEN", EPHEMERAL),
    );
    let mut client = connect(gateway.addr("proxy"), TIMEOUT);
    client.write_all(b"POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n4\r\nabcd\r\n").unwrap();
    let mut upstream = backend.accept().unwrap().0;
    upstream.set_read_timeout(Some(TIMEOUT)).unwrap();
    let mut wire = Vec::new();
    let mut buf = [0; 1024];
    while !wire.windows(4).any(|s| s == b"abcd") {
        let n = upstream.read(&mut buf).unwrap();
        assert_ne!(n, 0);
        wire.extend_from_slice(&buf[..n]);
    }
    client.write_all(b"1\r\ne\r\n0\r\n\r\n").unwrap();
    let mut response = String::new();
    client.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 413"), "{response}");
    upstream.read_to_end(&mut wire).unwrap();
    assert!(!wire.ends_with(b"0\r\n\r\n"), "{wire:?}");
}

#[test]
fn http1_header_and_body_deadlines_close_stalled_requests() {
    let dir = tempfile::tempdir_in(".").unwrap();
    let config = dir.path().join("routes.yml");
    std::fs::write(&config, "_format_version: '3.0'\nservices:\n- name: echo\n  url: http://127.0.0.1:1\n  routes:\n  - paths: [/]\n    plugins:\n    - name: request-size-limiting\n").unwrap();
    let gateway = Gateway::start(
        serve_command(BIN, &[Listen::Http])
            .args(["--config"])
            .arg(&config)
            .env("KONG_DATABASE", "off")
            .env("KONG_NGINX_WORKER_PROCESSES", "1")
            .env("KONG_NGINX_HTTP_CLIENT_HEADER_TIMEOUT", "100ms")
            .env("KONG_NGINX_PROXY_CLIENT_BODY_TIMEOUT", "100ms")
            .env("KONG_PROXY_LISTEN", EPHEMERAL),
    );
    for partial in [
        "GET / HTTP/1.1\r\nHost:",
        "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\na",
    ] {
        let mut client = connect(gateway.addr("proxy"), TIMEOUT);
        client.write_all(partial.as_bytes()).unwrap();
        let mut result = Vec::new();
        client.read_to_end(&mut result).unwrap();
    }
}

#[test]
fn custom_ciphers_and_preference_are_enforced_by_handshake() {
    use openssl::ssl::SslVersion;
    let tls = format!("{EPHEMERAL} ssl");
    for (prefer, expected) in [
        ("on", "ECDHE-RSA-AES128-GCM-SHA256"),
        ("off", "ECDHE-RSA-AES256-GCM-SHA384"),
    ] {
        let gateway = Gateway::start(
            serve_command(BIN, &[Listen::Https])
                .env("KONG_DATABASE", "off")
                .env("KONG_NGINX_WORKER_PROCESSES", "1")
                .env("KONG_SSL_CIPHER_SUITE", "custom")
                .env("KONG_SSL_PROTOCOLS", "TLSv1.2")
                .env("KONG_SSL_DHPARAM", "ffdhe2048")
                .env("KONG_SSL_CIPHERS", "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384:DHE-RSA-AES128-GCM-SHA256")
                .env("KONG_SSL_PREFER_SERVER_CIPHERS", prefer)
                .env("KONG_PROXY_LISTEN", &tls),
        );
        let handshake = |list: &str| {
            let mut connector = SslConnector::builder(SslMethod::tls_client()).unwrap();
            connector.set_verify(SslVerifyMode::NONE);
            connector
                .set_max_proto_version(Some(SslVersion::TLS1_2))
                .unwrap();
            connector.set_cipher_list(list).unwrap();
            connector
                .build()
                .connect("localhost", connect(gateway.addr("proxy_tls"), TIMEOUT))
        };
        let chosen = handshake("ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256").unwrap();
        assert_eq!(chosen.ssl().current_cipher().unwrap().name(), expected);
        assert!(handshake("ECDHE-RSA-CHACHA20-POLY1305").is_err());
        assert!(handshake("DHE-RSA-AES128-GCM-SHA256").is_ok());
    }
}

#[test]
fn ineffective_node_keys_warn_once_and_matching_values_are_quiet() {
    let dir = tempfile::tempdir_in(".").unwrap();
    let conf = dir.path().join("kong.conf");
    std::fs::write(
        &conf,
        "database = off
ssl_protocols = TLSv1.3
ssl_prefer_server_ciphers = on
ssl_dhparam = ffdhe2048
nginx_http_ssl_protocols = TLSv1.3 TLSv1.2
nginx_stream_ssl_protocols = TLSv1.3
nginx_stream_ssl_prefer_server_ciphers = off
nginx_stream_ssl_dhparam = ffdhe3072
nginx_http_ssl_ciphers = AES256-SHA
ssl_ciphers = AES128-SHA
client_max_body_size = 1
nginx_client_max_body_size = 2",
    )
    .unwrap();
    let result = command()
        .args(["config", "check", "--conf"])
        .arg(&conf)
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    let out = String::from_utf8(result.stdout).unwrap();
    for key in [
        "ssl_protocols",
        "ssl_prefer_server_ciphers",
        "nginx_stream_ssl_protocols",
        "nginx_stream_ssl_dhparam",
        "nginx_http_ssl_ciphers",
        "ssl_ciphers",
        "client_max_body_size",
        "nginx_client_max_body_size",
    ] {
        let warnings: Vec<_> = out
            .lines()
            .filter(|line| line.starts_with(&format!("Warning: {key}:")))
            .collect();
        assert_eq!(warnings.len(), 1, "{out}");
        assert!(warnings[0].contains(if key.ends_with("body_size") {
            "nginx_http_client_max_body_size"
        } else {
            "ssl_cipher_suite = custom"
        }));
    }
    for key in [
        "ssl_dhparam",
        "nginx_http_ssl_protocols",
        "nginx_stream_ssl_prefer_server_ciphers",
    ] {
        assert!(!out.contains(&format!("Warning: {key}:")), "{out}");
    }
}

#[test]
fn mixed_tls_lists_warn_and_keep_working_selections() {
    let dir = tempfile::tempdir_in(".").unwrap();
    let conf = dir.path().join("kong.conf");
    let check = |protocols: &str, ciphers: &str| {
        std::fs::write(&conf, format!("database = off\nssl_cipher_suite = custom\nssl_protocols = {protocols}\nssl_ciphers = {ciphers}")).unwrap();
        command()
            .args(["config", "check", "--conf"])
            .arg(&conf)
            .output()
            .unwrap()
    };
    let result = check(
        "TLSv1 TLSv1.1 TLSv1.2 TLSv1.3",
        "AES128-SHA:INVALID:TLS_AES_128_GCM_SHA256",
    );
    assert!(result.status.success(), "{result:?}");
    let out = String::from_utf8(result.stdout).unwrap();
    for name in ["INVALID", "TLS_AES_128_GCM_SHA256", "TLSv1,", "TLSv1.1"] {
        assert_eq!(out.matches(name).count(), 1, "{out}");
    }
    assert!(!check("TLSv1 TLSv1.1", "AES128-SHA").status.success());
    assert!(
        !check("TLSv1.2", "INVALID:TLS_AES_128_GCM_SHA256")
            .status
            .success()
    );
}

#[test]
fn skipped_ciphers_from_a_vault_remain_redacted() {
    let dir = tempfile::tempdir_in(".").unwrap();
    let conf = dir.path().join("kong.conf");
    std::fs::write(
        &conf,
        "database = off\nssl_cipher_suite = custom\nssl_ciphers = {vault://env/cipher-list}\n",
    )
    .unwrap();
    let result = command()
        .args(["config", "check", "--conf"])
        .arg(&conf)
        .env("CIPHER_LIST", "AES128-SHA:private-selector")
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    let out = String::from_utf8(result.stdout).unwrap();
    assert!(out.contains("Warning: ssl_ciphers:"));
    assert!(!out.contains("private-selector"));
}

#[test]
fn named_suites_negotiate_the_oracle_versions() {
    use openssl::ssl::SslVersion;
    for (suite, ciphers, permitted) in [
        ("old", None, [true; 4]),
        ("fips", None, [false, false, true, false]),
        (
            "custom",
            Some("AES128-SHA:INVALID:TLS_AES_128_GCM_SHA256"),
            [false, false, true, true],
        ),
        ("custom", Some("AES128-SHA:@SECLEVEL=0"), [true; 4]),
    ] {
        let mut cmd = serve_command(BIN, &[Listen::Https]);
        cmd.env("KONG_DATABASE", "off")
            .env("KONG_NGINX_WORKER_PROCESSES", "1")
            .env("KONG_PROXY_LISTEN", format!("{EPHEMERAL} ssl"))
            .env("KONG_SSL_CIPHER_SUITE", suite);
        if let Some(ciphers) = ciphers {
            cmd.env("KONG_SSL_PROTOCOLS", "TLSv1 TLSv1.1 TLSv1.2 TLSv1.3")
                .env("KONG_SSL_CIPHERS", ciphers);
        }
        let gateway = Gateway::start(&mut cmd);
        for (version, expected) in [
            SslVersion::TLS1,
            SslVersion::TLS1_1,
            SslVersion::TLS1_2,
            SslVersion::TLS1_3,
        ]
        .into_iter()
        .zip(permitted)
        {
            let mut connector = SslConnector::builder(SslMethod::tls_client()).unwrap();
            connector.set_verify(SslVerifyMode::NONE);
            connector.set_cipher_list("ALL:@SECLEVEL=0").unwrap();
            connector.set_min_proto_version(Some(version)).unwrap();
            connector.set_max_proto_version(Some(version)).unwrap();
            let result = connector
                .build()
                .connect("localhost", connect(gateway.addr("proxy_tls"), TIMEOUT));
            assert_eq!(result.is_ok(), expected, "{suite} {version:?} {result:?}");
        }
    }
}

#[test]
fn trickled_headers_and_tls_handshake_have_a_deadline() {
    let gateway = Gateway::start(
        serve_command(
            BIN,
            &[Listen::Http, Listen::Https, Listen::Admin, Listen::Status],
        )
        .env("KONG_DATABASE", "off")
        .env("KONG_NGINX_WORKER_PROCESSES", "1")
        .env("KONG_PROXY_LISTEN", format!("{EPHEMERAL}, 127.0.0.2:0 ssl"))
        .env("KONG_ADMIN_LISTEN", EPHEMERAL)
        .env("KONG_STATUS_LISTEN", EPHEMERAL)
        .env("KONG_PROXY_ERROR_LOG", "/dev/stderr")
        .env("KONG_NGINX_HTTP_CLIENT_HEADER_TIMEOUT", "200ms"),
    );
    for name in ["proxy", "admin", "status"] {
        for reused in [false, true] {
            let mut client = connect(gateway.addr(name), TIMEOUT);
            if reused {
                for _ in 0..2 {
                    client
                        .write_all(b"GET /status HTTP/1.1\r\nHost: localhost\r\n\r\n")
                        .unwrap();
                    let mut headers = Vec::new();
                    while !headers.ends_with(b"\r\n\r\n") {
                        let mut byte = [0];
                        client.read_exact(&mut byte).unwrap();
                        headers.push(byte[0]);
                    }
                    let headers = String::from_utf8(headers).unwrap().to_ascii_lowercase();
                    assert!(!headers.contains("connection: close"), "{name} {headers}");
                    let len = headers
                        .lines()
                        .find_map(|line| line.strip_prefix("content-length: "))
                        .unwrap()
                        .parse::<usize>()
                        .unwrap();
                    client.read_exact(&mut vec![0; len]).unwrap();
                    thread::sleep(Duration::from_millis(260));
                }
                // Empty lines alone look like a header terminator. Pingora
                // accepts them before the request line and still needs time
                // to be bounded from their arrival.
                client.write_all(b"\r\n\r\n").unwrap();
                thread::sleep(Duration::from_millis(55));
            }
            client.write_all(b"GET / HTTP/1.1\r\nHost: ").unwrap();
            assert_trickle_closed(client);
        }
    }

    let mut tls = connect(gateway.addr("proxy_tls"), TIMEOUT);
    tls.write_all(b"\x16\x03\x01\x01\x00").unwrap();
    assert_trickle_closed(tls);
    let mut invalid_tls = connect(gateway.addr("proxy_tls"), TIMEOUT);
    invalid_tls
        .write_all(b"\x16\x03\x01\x00\x05\x01\x00\x00\x01\x00")
        .unwrap();
    let _ = invalid_tls.read_to_end(&mut Vec::new());
    let mut connector = SslConnector::builder(SslMethod::tls_client()).unwrap();
    connector.set_verify(SslVerifyMode::NONE);
    let tls = connect(gateway.addr("proxy_tls"), TIMEOUT);
    thread::sleep(Duration::from_millis(130));
    let mut tls = connector.build().connect("localhost", tls).unwrap();
    tls.write_all(b"GET / HTTP/1.1\r\nHost: ").unwrap();
    thread::sleep(Duration::from_millis(130));
    let _ = tls.write_all(b"localhost\r\n\r\n");
    assert!(!matches!(tls.read(&mut [0; 1]), Ok(1)));
    let logs = gateway.stderr();
    for event in ["Downstream handshake timeout", "Downstream handshake error"] {
        assert!(
            logs.lines()
                .any(|line| line.contains("ERROR") && line.contains(event)),
            "{logs}"
        );
    }
}

fn assert_trickle_closed(mut client: std::net::TcpStream) {
    // All gaps are shorter than the timeout. A per-read timer would
    // still allow the client to complete the request after 330 ms.
    for _ in 0..6 {
        thread::sleep(Duration::from_millis(55));
        if client.write_all(b"a").is_err() {
            return;
        }
    }
    let _ = client.write_all(b"\r\n\r\n");
    match client.read(&mut [0; 1]) {
        Ok(0) => (),
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => (),
        other => panic!("expected header deadline to close connection, got {other:?}"),
    }
}

#[test]
fn http1_header_deadline_includes_cleartext_protocol_detection() {
    let gateway = Gateway::start(
        serve_command(BIN, &[Listen::Http])
            .env("KONG_DATABASE", "off")
            .env("KONG_NGINX_WORKER_PROCESSES", "1")
            .env("KONG_PROXY_LISTEN", format!("{EPHEMERAL} http2"))
            .env("KONG_NGINX_PROXY_CLIENT_HEADER_TIMEOUT", "200ms"),
    );
    let mut client = connect(gateway.addr("proxy"), TIMEOUT);
    client.write_all(b"GET / HTTP/1.1\r\nX: ").unwrap();
    assert_trickle_closed(client);
}

#[test]
fn body_limit_preserves_upgrades_retries_and_multipart_boundaries() {
    let backend = listen_tcp("127.0.0.1");
    let dir = tempfile::tempdir_in(".").unwrap();
    let config = dir.path().join("routes.yml");
    std::fs::write(&config, format!("_format_version: '3.0'\nservices:\n- name: echo\n  url: http://{}\n  routes:\n  - paths: [/]\n    request_buffering: false\n", backend.local_addr().unwrap())).unwrap();
    let gateway = Gateway::start(
        serve_command(BIN, &[Listen::Http, Listen::Admin])
            .arg("--config")
            .arg(&config)
            .env("KONG_DATABASE", "off")
            .env("KONG_NGINX_WORKER_PROCESSES", "1")
            .env("KONG_PROXY_LISTEN", EPHEMERAL)
            .env("KONG_ADMIN_LISTEN", EPHEMERAL)
            .env("KONG_NGINX_PROXY_CLIENT_BODY_TIMEOUT", "200ms")
            .env("KONG_NGINX_PROXY_CLIENT_MAX_BODY_SIZE", "4")
            .env("KONG_NGINX_ADMIN_CLIENT_MAX_BODY_SIZE", "256"),
    );
    backend.set_nonblocking(true).unwrap();
    let accept = || {
        let start = std::time::Instant::now();
        let mut socket = loop {
            match backend.accept() {
                Ok((socket, _)) => break socket,
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock && start.elapsed() < TIMEOUT =>
                {
                    thread::sleep(Duration::from_millis(10))
                }
                Err(e) => panic!("upstream accept: {e}"),
            }
        };
        socket.set_read_timeout(Some(TIMEOUT)).unwrap();
        let mut headers = Vec::new();
        while !headers.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            socket.read_exact(&mut byte).unwrap();
            headers.push(byte[0]);
        }
        if headers.starts_with(b"GET") {
            assert!(
                String::from_utf8_lossy(&headers)
                    .to_ascii_lowercase()
                    .contains("upgrade: websocket")
            );
        }
        socket
    };
    let mut ws = connect(gateway.addr("proxy"), TIMEOUT);
    ws.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").unwrap();
    let mut upstream = accept();
    upstream.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n").unwrap();
    let mut response = [0; 4096];
    let n = ws.read(&mut response).unwrap();
    assert!(response[..n].starts_with(b"HTTP/1.1 101"));
    thread::sleep(Duration::from_millis(300));
    let frame = b"\x82\x89\x00\x00\x00\x00abcdefghi";
    ws.write_all(frame).unwrap();
    let mut received = [0; 15];
    upstream.read_exact(&mut received).unwrap();
    assert_eq!(&received, frame);
    let reply = b"\x82\x09abcdefghi";
    upstream.write_all(reply).unwrap();
    let mut received = [0; 11];
    ws.read_exact(&mut received).unwrap();
    assert_eq!(&received, reply);
    drop(upstream);
    drop(ws);
    let mut oversized_ws = connect(gateway.addr("proxy"), TIMEOUT);
    oversized_ws.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nContent-Length: 5\r\n\r\nabcde").unwrap();
    let n = oversized_ws.read(&mut response).unwrap();
    assert!(response[..n].starts_with(b"HTTP/1.1 413"));
    assert_eq!(
        backend.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    let mut client = connect(gateway.addr("proxy"), TIMEOUT);
    client.write_all(b"PUT / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\nConnection: close\r\n\r\nabcd").unwrap();
    for attempt in 0..2 {
        let mut upstream = accept();
        let mut body = [0; 4];
        upstream.read_exact(&mut body).unwrap();
        assert_eq!(&body, b"abcd");
        if attempt == 1 {
            upstream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
        }
    }
    let n = client.read(&mut response).unwrap();
    assert!(response[..n].starts_with(b"HTTP/1.1 200"));
    // With request buffering off, nginx cannot retry a body already
    // forwarded in pieces. Ensure the upstream gets the first piece
    // before allowing the client to send the rest.
    let mut client = connect(gateway.addr("proxy"), TIMEOUT);
    client.write_all(b"PUT / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\nConnection: close\r\n\r\nab").unwrap();
    let mut upstream = accept();
    let mut part = [0; 2];
    upstream.read_exact(&mut part).unwrap();
    assert_eq!(&part, b"ab");
    client.write_all(b"cd").unwrap();
    upstream.read_exact(&mut part).unwrap();
    assert_eq!(&part, b"cd");
    drop(upstream);
    let n = client.read(&mut response).unwrap();
    assert!(response[..n].starts_with(b"HTTP/1.1 502"));
    assert_eq!(
        backend.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    for (size, code) in [(256, "201"), (257, "413")] {
        let mut admin = connect(gateway.addr("admin"), TIMEOUT);
        let mut body = String::from(
            "--x\r\nContent-Disposition: form-data; name=\"config\"; filename=\"kong.yml\"\r\n\r\n_format_version: \"3.0\"\n#",
        );
        body.push_str(&" ".repeat(size - 9 - body.len()));
        body.push_str("\r\n--x--\r\n");
        write!(admin,"POST /config HTTP/1.1\r\nHost: localhost\r\nContent-Type: multipart/form-data; boundary=x\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n{body}").unwrap();
        let n = admin.read(&mut response).unwrap();
        assert!(
            response[..n].starts_with(format!("HTTP/1.1 {code}").as_bytes()),
            "{}",
            String::from_utf8_lossy(&response[..n])
        );
    }
}

#[test]
fn http_proxy_protocol_checks_the_header_before_http() {
    let dir = tempfile::tempdir().unwrap();
    let document = dir.path().join("kong.yml");
    std::fs::write(
        &document,
        r#"_format_version: "3.0"
services:
  - name: example
    url: http://127.0.0.1:1
    routes:
      - paths: [/]
        plugins:
          - name: ip-restriction
            config: {deny: [203.0.113.5]}
          - name: request-termination
            config: {status_code: 200, content_type: text/plain, body: accepted}
"#,
    )
    .unwrap();

    let listener = format!("{EPHEMERAL} proxy_protocol");
    let access_log = dir.path().join("proxy.log");
    let gateway = Gateway::start(
        serve_command(BIN, &[Listen::Http, Listen::Admin, Listen::Status])
            .arg("--config")
            .arg(&document)
            .args(["--threads", "1"])
            .env("KONG_PROXY_LISTEN", &listener)
            .env("KONG_PROXY_ACCESS_LOG", &access_log)
            .env("KONG_ADMIN_LISTEN", &listener)
            .env("KONG_STATUS_LISTEN", &listener)
            .env("KONG_REAL_IP_HEADER", "proxy_protocol")
            .env("KONG_TRUSTED_IPS", "127.0.0.1")
            .env("KONG_NGINX_HTTP_CLIENT_HEADER_TIMEOUT", "300ms"),
    );
    let proxy = gateway.addr("proxy");
    let asserted = b"PROXY TCP4 203.0.113.5 192.0.2.2 31234 8443\r\n";
    let mut socket = connect(proxy, TIMEOUT);
    socket.write_all(asserted).unwrap();
    assert!(get(socket, "/").contains("IP address not allowed: 203.0.113.5"));
    let deadline = std::time::Instant::now() + TIMEOUT;
    loop {
        let log = std::fs::read_to_string(&access_log).unwrap_or_default();
        if log.contains("203.0.113.5 ") {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "{log}");
        thread::sleep(Duration::from_millis(10));
    }

    for preface in [
        &b"PROXY UNKNOWN\r\n"[..],
        &b"\r\n\r\n\0\r\nQUIT\n\x20\0\0\0"[..],
    ] {
        let mut socket = connect(proxy, TIMEOUT);
        socket.write_all(preface).unwrap();
        assert!(get(socket, "/").ends_with("accepted"));
    }
    for kind in ["admin", "status"] {
        let mut socket = connect(gateway.addr(kind), TIMEOUT);
        socket.write_all(asserted).unwrap();
        assert!(get(socket, "/status").starts_with("HTTP/1.1 200"));
    }
    for invalid in [
        &b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"[..],
        &b"PROXY TCP4 203.0.113.5"[..],
        &b"PROXY TCP4 203.0.113.5 192.0.2.2 31234 8443\r\n"[..],
        &b"\r\n\r\n\0\r\nQUIT\n\x21\x11\xff\xff"[..],
    ] {
        let mut socket = connect(proxy, TIMEOUT);
        socket.write_all(invalid).unwrap();
        socket.shutdown(std::net::Shutdown::Write).ok();
        assert_proxy_header_closed(socket);
    }
    let mut socket = connect(proxy, Duration::from_secs(1));
    socket.write_all(b"PROXY ").unwrap();
    assert_proxy_header_closed(socket);
}

fn assert_proxy_header_closed(mut socket: std::net::TcpStream) {
    match socket.read(&mut [0]) {
        Ok(0) => {}
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
        result => panic!("expected a closed PROXY connection, received {result:?}"),
    }
}

#[test]
fn error_templates_load_once_and_warn_on_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let template = dir.path().join("error.txt");
    std::fs::write(&template, "initial %s").unwrap();
    let config = dir.path().join("kong.yml");
    std::fs::write(&config, "_format_version: '3.0'\n").unwrap();
    std::fs::write(dir.path().join("inline:message"), "<p>%s</p>").unwrap();
    std::fs::write(dir.path().join("base64:Y3VzdG9tOiAlcw=="), "custom: %s").unwrap();
    std::fs::write(dir.path().join("invalid"), "%s%s%s").unwrap();
    let conf = dir.path().join("kong.conf");
    std::fs::write(&conf, "database = off\nerror_template_xml = invalid\n").unwrap();
    let gateway = Gateway::start(
        serve_command(BIN, &[Listen::Http])
            .current_dir(dir.path())
            .arg("--conf")
            .arg(&conf)
            .args(["--listen", EPHEMERAL, "--threads", "1"])
            .arg("--config")
            .arg(&config)
            .env("KONG_ERROR_TEMPLATE_JSON", &template)
            .env("KONG_ERROR_TEMPLATE_HTML", "inline:message")
            .env("KONG_ERROR_TEMPLATE_PLAIN", "base64:Y3VzdG9tOiAlcw=="),
    );
    let listener = gateway.addr("proxy");
    assert!(
        get(connect(listener, TIMEOUT), "/")
            .ends_with("initial no Route matched with those values")
    );

    std::fs::write(&template, "modified %s").unwrap();
    gateway.hup();
    assert!(
        get(connect(listener, TIMEOUT), "/")
            .ends_with("initial no Route matched with those values")
    );
    for (accept, body) in [
        ("text/html", "<p>no Route matched with those values</p>"),
        ("text/plain", "custom: no Route matched with those values"),
    ] {
        let mut socket = connect(listener, TIMEOUT);
        write!(
            socket,
            "GET / HTTP/1.1\r\nHost: localhost\r\nAccept: {accept}\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut raw = String::new();
        socket.read_to_string(&mut raw).unwrap();
        assert!(raw.ends_with(body), "{raw}");
    }
    let mut socket = connect(listener, TIMEOUT);
    socket.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nAccept: application/xml\r\nConnection: close\r\n\r\n").unwrap();
    let mut raw = String::new();
    socket.read_to_string(&mut raw).unwrap();
    assert!(raw.contains("<message>no Route matched with those values</message>"));
    let warning = "Warning: error_template_xml: format takes at most two arguments";
    assert_eq!(gateway.stderr().matches(warning).count(), 1);
    let output = command()
        .arg0("kong")
        .current_dir(dir.path())
        .arg("check")
        .arg(&conf)
        .env("KONG_ERROR_TEMPLATE_HTML", "inline:missing")
        .env("KONG_ERROR_TEMPLATE_JSON", "base64:YWJj")
        .env("KONG_ERROR_TEMPLATE_PLAIN", ".")
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(stdout.matches(warning).count(), 1);
    for property in ["html", "json", "plain"] {
        assert_eq!(
            stdout
                .matches(&format!("Warning: error_template_{property}:"))
                .count(),
            1
        );
    }
    assert!(stdout.contains("expected a regular file"));
}
