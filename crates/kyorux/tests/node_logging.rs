use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use kyorux_test_support::{EPHEMERAL, Gateway, Listen, connect, serve_command};

const BIN: &str = env!("CARGO_BIN_EXE_kyorux");
const TIMEOUT: Duration = Duration::from_secs(5);
const CONFIG: &str = r#"
_format_version: '3.0'
routes:
- name: logged
  paths: [/logged]
  plugins:
  - name: request-termination
    config: {status_code: 204}
- name: private-query
  paths: [/private-query]
  plugins:
  - name: key-auth
    config: {hide_credentials: true, key_in_query: true}
  - name: request-termination
    config: {status_code: 204}
consumers:
- username: member
  keyauth_credentials: [{key: fixture-key}]
"#;

fn serve(root: &Path, properties: &str) -> Gateway {
    let conf = root.join("kong.conf");
    let config = root.join("kong.yml");
    fs::write(&config, CONFIG).unwrap();
    fs::write(&conf, properties).unwrap();
    Gateway::start(
        serve_command(BIN, &[Listen::Http, Listen::Admin, Listen::Status])
            .arg("--prefix")
            .arg(root)
            .arg("--conf")
            .arg(conf)
            .arg("--config")
            .arg(config)
            .args([
                "--listen",
                EPHEMERAL,
                "--admin-listen",
                EPHEMERAL,
                "--status-listen",
                EPHEMERAL,
                "--threads",
                "1",
            ]),
    )
}

fn get(gateway: &Gateway, listener: &str, path: &str) -> String {
    let mut socket = connect(gateway.addr(listener), TIMEOUT);
    write!(
        socket,
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut response = String::new();
    socket.read_to_string(&mut response).unwrap();
    response
}

fn wait(mut check: impl FnMut() -> bool) {
    let deadline = Instant::now() + TIMEOUT;
    while !check() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for log output"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn access_and_error_logs_reopen_and_respect_listener_settings() {
    let root = tempfile::tempdir().unwrap();
    let gateway = serve(
        root.path(),
        "\
proxy_access_log = logs/proxy.log
proxy_error_log = off
admin_access_log = off
admin_error_log = logs/admin-errors.log
status_access_log = /dev/stderr combined
status_error_log = off
log_level = warn
kyorux_admin_auth = on
kyorux_admin_auth_token = fixture-bootstrap-token-for-log-test
kyorux_admin_audit_log = off
",
    );
    let proxy = root.path().join("logs/proxy.log");
    let errors = root.path().join("logs/admin-errors.log");
    assert!(get(&gateway, "proxy", "/logged/before?secret=hidden").starts_with("HTTP/1.1 204"));
    assert!(get(&gateway, "admin", "/consumers/hidden").starts_with("HTTP/1.1 401"));
    assert!(get(&gateway, "status", "/status/ready?logged=yes").starts_with("HTTP/1.1 200"));
    wait(|| {
        fs::read_to_string(&proxy)
            .unwrap()
            .contains("/logged/before")
            && fs::read_to_string(&errors)
                .unwrap()
                .contains("authentication failed")
            && gateway.stderr().contains("/status/ready?logged=yes")
    });

    let old_proxy = proxy.with_extension("old");
    let old_errors = errors.with_extension("old");
    fs::rename(&proxy, &old_proxy).unwrap();
    fs::rename(&errors, &old_errors).unwrap();
    gateway.reopen_logs();
    wait(|| proxy.exists() && errors.exists());

    get(&gateway, "proxy", "/logged/after");
    get(&gateway, "admin", "/services/hidden");
    wait(|| {
        fs::read_to_string(&proxy)
            .unwrap()
            .contains("/logged/after")
            && fs::read_to_string(&errors)
                .unwrap()
                .contains("/services/:services")
    });
    let before = fs::read_to_string(old_proxy).unwrap();
    assert!(before.contains("GET /logged/before HTTP/1.1"), "{before}");
    assert!(
        !before.contains("hidden") && !before.contains("/logged/after"),
        "{before}"
    );
    assert!(
        !fs::read_to_string(old_errors)
            .unwrap()
            .contains("/services/:services")
    );
    assert!(!root.path().join("logs/admin_access.log").exists());
    assert!(!root.path().join("logs/error.log").exists());
}

#[test]
fn access_log_redacts_hidden_query_credentials() {
    let root = tempfile::tempdir().unwrap();
    let gateway = serve(root.path(), "proxy_access_log = /dev/stdout combined\n");
    let response = get(&gateway, "proxy", "/private-query?apikey=fixture-key&a=1");
    assert!(response.starts_with("HTTP/1.1 204"), "{response}");
    wait(|| {
        gateway
            .stdout()
            .contains("/private-query?apikey=REDACTED&a=1")
    });
    assert!(!gateway.stdout().contains("fixture-key"));
}

#[test]
fn error_level_filters_diagnostics_and_access_can_use_stdout() {
    let root = tempfile::tempdir().unwrap();
    let gateway = serve(
        root.path(),
        "\
proxy_access_log = /dev/stdout combined
admin_error_log = logs/admin-errors.log
log_level = error
kyorux_admin_auth = on
kyorux_admin_auth_token = fixture-bootstrap-token-for-log-test
kyorux_admin_audit_log = off
",
    );
    get(&gateway, "admin", "/status");
    get(&gateway, "proxy", "/logged/combined?visible=yes");
    wait(|| {
        gateway
            .stdout()
            .contains("GET /logged/combined?visible=yes HTTP/1.1")
    });
    assert!(!gateway.stdout().contains("kong_request_id:"));
    assert!(
        fs::read(root.path().join("logs/admin-errors.log"))
            .unwrap()
            .is_empty()
    );
}
