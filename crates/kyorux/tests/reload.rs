use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use kyorux_test_support::{EPHEMERAL, Gateway, Listen, listen_tcp, serve_command};
use serde_json::{Value, json};

const TIMEOUT: Duration = Duration::from_secs(10);
const INVALID: &str = "_format_version: '3.0'\nplugins: [{name: unknown-a}, {name: unknown-b}]\n";

const BIN: &str = env!("CARGO_BIN_EXE_kyorux");

fn revision_command(dir: &Path, config: &Path, listeners: &[Listen]) -> Command {
    let mut command = serve_command(BIN, listeners);
    command
        .arg("--config")
        .arg(config)
        .arg("--state-dir")
        .arg(dir.join("state"))
        .args(["--listen", EPHEMERAL, "--threads", "2"])
        .env("RUST_LOG", "info");
    command
}

fn start_revision(dir: &Path, config: &Path) -> (Gateway, [SocketAddr; 3]) {
    let gateway = Gateway::start(
        revision_command(dir, config, &[Listen::Http, Listen::Admin, Listen::Status]).args([
            "--admin-listen",
            EPHEMERAL,
            "--status-listen",
            EPHEMERAL,
        ]),
    );
    let addresses = ["proxy", "admin", "status"].map(|kind| gateway.addr(kind));
    (gateway, addresses)
}

struct Response {
    status: u16,
    headers: String,
    body: String,
}

impl Response {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap()
    }

    fn assert_revision(&self) {
        assert_eq!(self.status, 200, "{}", self.body);
        assert!(matches!(self.body.as_str(), "alpha" | "beta"));
        assert!(
            self.headers.lines().any(|line| line
                .eq_ignore_ascii_case(&format!("access-control-expose-headers: x-{}", self.body))),
            "upstream returned {}, headers were {}",
            self.body,
            self.headers
        );
    }
}

/// Sends a request. `POST /config` answers 429 while another reload holds
/// the writer lock (for example a SIGHUP reload still persisting state), so
/// it is retried like a Kong client would.
fn request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &str,
    body: &str,
) -> io::Result<Response> {
    let deadline = Instant::now() + TIMEOUT;
    loop {
        let response = request_once(addr, method, path, headers, body)?;
        if method != "POST" || response.status != 429 || Instant::now() >= deadline {
            return Ok(response);
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn request_once(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &str,
    body: &str,
) -> io::Result<Response> {
    let mut stream = TcpStream::connect_timeout(&addr, TIMEOUT)?;
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n{headers}\r\n{body}",
        body.len()
    )?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw)?;
    let (headers, body) = raw.split_once("\r\n\r\n").expect("complete HTTP response");
    let status = headers
        .split_ascii_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    Ok(Response {
        status,
        headers: headers.into(),
        body: body.into(),
    })
}

fn get(addr: SocketAddr, path: &str) -> Response {
    request(addr, "GET", path, "", "").unwrap()
}

fn eventually(mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + TIMEOUT;
    while !condition() {
        assert!(Instant::now() < deadline, "condition timed out");
        thread::sleep(Duration::from_millis(10));
    }
}

fn config(upstream: SocketAddr, label: &str) -> String {
    json!({
        "_format_version": "3.0",
        "services": [{
            "name": label,
            "url": format!("http://{upstream}/{label}"),
            "routes": [{"paths": ["/"]}],
            "plugins": [{"name": "cors", "config": {"exposed_headers": [format!("x-{label}")]}}]
        }]
    })
    .to_string()
}

#[test]
fn reloads_during_traffic_and_recovers_persisted_revision() {
    let dir = tempfile::tempdir().unwrap();
    let primary = dir.path().join("primary.yml");
    let listener = listen_tcp("127.0.0.1");
    let upstream = listener.local_addr().unwrap();
    let (arrived, held) = std::sync::mpsc::channel();
    let (release, resume) = std::sync::mpsc::channel();
    let resume = Arc::new(std::sync::Mutex::new(resume));
    let upstream_thread = thread::spawn(move || {
        for socket in listener.incoming() {
            let mut socket = socket.unwrap();
            socket.set_read_timeout(Some(TIMEOUT)).unwrap();
            let mut uri = None;
            let mut reader = BufReader::new(&mut socket);
            for line in reader.by_ref().lines() {
                let line = line.unwrap();
                if line.is_empty() {
                    break;
                }
                if line.starts_with("GET ") {
                    uri = line.split_ascii_whitespace().nth(1).map(str::to_owned);
                }
            }
            let Some(uri) = uri else { break };
            let arrived = arrived.clone();
            let resume = resume.clone();
            thread::spawn(move || {
                let body = if let Some((path, "hold=1")) = uri.split_once('?') {
                    arrived.send(()).unwrap();
                    resume.lock().unwrap().recv_timeout(TIMEOUT).unwrap();
                    path
                } else {
                    &uri
                };
                let body = body.trim_matches('/');
                write!(
                    socket,
                    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            });
        }
    });

    let (gateway, [proxy, admin, status]) = start_revision(dir.path(), &primary);
    let unavailable = get(status, "/status/ready");
    assert_eq!(unavailable.status, 503);
    assert_eq!(
        unavailable.json(),
        json!({"message": "no configuration available (configuration hash is not initialized)"})
    );
    assert_eq!(get(proxy, "/").status, 503);

    let alpha = config(upstream, "alpha");
    let beta = config(upstream, "beta");
    fs::write(&primary, &alpha).unwrap();
    gateway.hup();
    eventually(|| get(status, "/status/ready").status == 200);
    assert_eq!(
        request_once(status, "POST", "/status/ready", "", "")
            .unwrap()
            .status,
        400
    );
    let drain = |params: &str| {
        request_once(
            status,
            "POST",
            "/status/ready",
            "Content-Type: application/x-www-form-urlencoded\r\n",
            params,
        )
        .unwrap()
        .status
    };
    assert_eq!(drain("status=draining&ttl=1"), 204);
    assert_eq!(get(status, "/status/ready").status, 503);
    eventually(|| get(status, "/status/ready").status == 200);
    assert_eq!(drain("status=draining&ttl=0"), 204);
    assert_eq!(
        get(status, "/status/ready").json(),
        json!({"message":"draining"})
    );
    assert_eq!(drain("status=ready"), 204);
    assert_eq!(
        get(status, "/status/ready").json(),
        json!({"message": "ready"})
    );
    let original_export = get(admin, "/config").json();
    let original_hash = get(status, "/status").json()["configuration_hash"].clone();
    let nested = format!("{}\"private-marker\"{}", "[".repeat(140), "]".repeat(140));
    for config in [
        format!(r#"{{"_format_version":"3.0","plugins":{nested}}}"#),
        format!("_format_version: '3.0'\nplugins: {nested}"),
    ] {
        let response = request(admin, "POST", "/config", "", &config).unwrap();
        assert_eq!(response.status, 400);
        assert!(!response.body.contains("private-marker"));
        assert_eq!(get(admin, "/config").json(), original_export);
    }
    let mut oversized = TcpStream::connect_timeout(&admin, TIMEOUT).unwrap();
    oversized.set_read_timeout(Some(TIMEOUT)).unwrap();
    oversized.write_all(b"POST /config HTTP/1.1\r\nHost: localhost\r\nContent-Length: 16777217\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n").unwrap();
    let mut status_line = String::new();
    BufReader::new(oversized)
        .read_line(&mut status_line)
        .unwrap();
    assert!(status_line.starts_with("HTTP/1.1 413"), "{status_line}");
    assert_eq!(
        request(
            admin,
            "POST",
            "/config?check_hash=1",
            "Content-Type: application/yaml\r\n",
            &alpha
        )
        .unwrap()
        .status,
        304
    );

    thread::scope(|scope| {
        let in_flight = scope.spawn(|| get(proxy, "/?hold=1"));
        held.recv_timeout(TIMEOUT).unwrap();
        let ready = Arc::new(Barrier::new(5));
        let workers: Vec<_> = (0..4)
            .map(|_| {
                let ready = ready.clone();
                scope.spawn(move || {
                    ready.wait();
                    for _ in 0..60 {
                        get(proxy, "/").assert_revision();
                        thread::sleep(Duration::from_millis(2));
                    }
                })
            })
            .collect();
        ready.wait();

        fs::write(&primary, &beta).unwrap();
        gateway.hup();
        eventually(|| get(status, "/status").json()["configuration_hash"] != original_hash);
        let current = get(status, "/status").json();
        assert_eq!(get(proxy, "/").body, "beta");

        fs::write(&primary, INVALID).unwrap();
        gateway.hup();
        eventually(|| {
            let log = gateway.logs();
            log.contains("unknown-a") && log.contains("unknown-b")
        });
        let invalid = request(admin, "POST", "/config?check_hash=1", "", INVALID).unwrap();
        assert_eq!(invalid.status, 400);
        assert_eq!(invalid.json()["code"], 14);
        assert_eq!(invalid.json()["name"], "invalid declarative configuration");
        assert!(
            invalid.json()["fields"]["plugins[0].name"]
                .as_str()
                .unwrap()
                .contains("unknown-a")
        );
        assert!(
            invalid.json()["fields"]["plugins[1].name"]
                .as_str()
                .unwrap()
                .contains("unknown-b")
        );
        assert_eq!(
            get(admin, "/status").json()["configuration_hash"],
            current["configuration_hash"]
        );
        assert_eq!(get(proxy, "/").body, "beta");

        release.send(()).unwrap();
        let response = in_flight.join().unwrap();
        response.assert_revision();
        assert_eq!(response.body, "alpha");
        for worker in workers {
            worker.join().unwrap();
        }
    });

    let form = form_urlencoded::Serializer::new(String::new())
        .append_pair("config", &alpha)
        .finish();
    let accepted = request(
        admin,
        "POST",
        "/config?check_hash=1",
        "Content-Type: application/x-www-form-urlencoded\r\n",
        &form,
    )
    .unwrap();
    assert_eq!(accepted.status, 201);
    assert!(accepted.json()["services"].is_object());
    assert_eq!(
        get(status, "/status").json()["configuration_hash"],
        original_hash
    );
    assert_eq!(fs::read_to_string(&primary).unwrap(), INVALID);
    drop(gateway);

    let (gateway, [proxy, _, status]) = start_revision(dir.path(), &primary);
    assert_eq!(get(status, "/status/ready").status, 200);
    assert_eq!(
        get(status, "/status").json()["configuration_hash"],
        original_hash
    );
    let restored = get(proxy, "/");
    restored.assert_revision();
    assert_eq!(restored.body, "alpha");
    drop(gateway);
    drop(TcpStream::connect(upstream).unwrap());
    upstream_thread.join().unwrap();
}

#[test]
fn local_quota_is_shared_across_proxy_workers() {
    let dir = tempfile::tempdir().unwrap();
    let primary = dir.path().join("primary.yml");
    fs::write(
        &primary,
        r#"
_format_version: '3.0'
routes:
  - name: limited
    paths: [/limited]
    plugins:
      - name: rate-limiting
        config: {policy: local, limit_by: ip, year: 1}
      - name: request-termination
        config: {status_code: 418}
"#,
    )
    .unwrap();
    let gateway = Gateway::start(&mut revision_command(dir.path(), &primary, &[Listen::Http]));
    let proxy = gateway.addr("proxy");
    assert_eq!(get(proxy, "/limited").status, 418);
    // Each request opens a fresh TCP connection and can land on either worker.
    for _ in 0..24 {
        assert_eq!(get(proxy, "/limited").status, 429);
    }
}

#[test]
fn prometheus_status_scrapes_follow_requests_and_reloads() {
    let dir = tempfile::tempdir().unwrap();
    let primary = dir.path().join("primary.yml");
    let upstream = listen_tcp("127.0.0.1");
    let upstream_addr = upstream.local_addr().unwrap();
    let worker = thread::spawn(move || {
        let (mut socket, _) = upstream.accept().unwrap();
        socket.set_read_timeout(Some(TIMEOUT)).unwrap();
        let mut req = BufReader::new(&mut socket);
        for line in req.by_ref().lines() {
            if line.unwrap().is_empty() {
                break;
            }
        }
        let mut body = [0; 5];
        req.read_exact(&mut body).unwrap();
        assert_eq!(&body, b"hello");
        write!(
            socket,
            "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 3\r\n\r\nbad"
        )
        .unwrap();
    });
    let config = format!(
        r#"
_format_version: '3.0'
services:
  - name: backend
    url: http://{upstream_addr}
    routes:
      - name: authenticated
        paths: [/auth]
        plugins:
          - name: key-auth
routes:
  - name: local
    paths: [/local]
    plugins:
      - name: request-termination
        config: {{status_code: 418, message: local}}
  - name: defaults
    paths: [/defaults]
    plugins:
      - name: request-termination
        config: {{status_code: 418, message: defaults}}
      - name: prometheus
consumers:
  - username: alice
    keyauth_credentials:
      - key: alice-key
plugins:
  - name: prometheus
    protocols: [http, tcp]
    config:
      per_consumer: true
      status_code_metrics: true
      latency_metrics: true
      bandwidth_metrics: true
      upstream_health_metrics: true
"#
    );
    fs::write(&primary, &config).unwrap();
    let (gateway, [proxy, admin, status]) = start_revision(dir.path(), &primary);
    assert_eq!(get(status, "/status/ready").status, 200);
    let before = get(status, "/metrics");
    assert_eq!(before.status, 200);
    assert!(
        before
            .headers
            .to_ascii_lowercase()
            .contains("content-type: text/plain; charset=utf-8")
    );
    assert!(before.body.contains("kong_datastore_reachable 1\n"));
    assert!(before.body.contains("kong_nginx_requests_total{"));
    assert!(!before.body.contains("kong_http_requests_total"));
    let node_info = before
        .body
        .lines()
        .find(|line| line.starts_with("kong_node_info{"))
        .unwrap();
    assert!(node_info.ends_with(r#",version="3.9.4"} 1"#));

    let refused = get(proxy, "/auth");
    assert_eq!(refused.status, 401);
    let forwarded = request_once(proxy, "POST", "/auth", "apikey: alice-key\r\n", "hello").unwrap();
    assert_eq!(forwarded.status, 400);
    assert_eq!(forwarded.body, "bad");
    worker.join().unwrap();
    assert_eq!(get(proxy, "/local").status, 418);
    assert_eq!(get(proxy, "/defaults").status, 418);
    assert_eq!(get(proxy, "/unmatched").status, 404);
    assert_eq!(get(proxy, "/metrics").status, 404);
    assert_eq!(
        request_once(status, "POST", "/metrics", "", "")
            .unwrap()
            .status,
        405
    );

    let body = get(status, "/metrics").body;
    assert!(
        body.lines()
            .all(|line| line.starts_with("# ") || line.starts_with("kong_"))
    );
    assert!(body.contains("# HELP kong_http_requests_total HTTP status codes per consumer/service/route in Kong\n# TYPE kong_http_requests_total counter\n"));
    assert!(body.contains(r#"kong_http_requests_total{service="backend",route="authenticated",code="401",source="kong",workspace="default",consumer=""} 1"#));
    assert!(body.contains(r#"kong_http_requests_total{service="backend",route="authenticated",code="400",source="service",workspace="default",consumer="alice"} 1"#));
    assert!(body.contains(r#"kong_http_requests_total{service="",route="local",code="418",source="kong",workspace="default",consumer=""} 1"#));
    assert!(!body.contains(r#"route="defaults""#));
    assert!(!body.contains("kong_upstream_target_health"));
    for state in ["accepted", "handled", "total"] {
        assert!(body.lines().any(|line| {
            line.starts_with("kong_nginx_connections_total{")
                && line.ends_with(&format!(r#"subsystem="http",state="{state}"}} 6"#))
        }));
    }

    let upstream_latency = r#"kong_upstream_latency_ms_bucket{service="backend",route="authenticated",workspace="default",le="+Inf"} 1"#;
    assert!(body.contains(upstream_latency));
    for name in ["kong_request_latency_ms", "kong_kong_latency_ms"] {
        assert!(body.contains(&format!(
            r#"{name}_count{{service="backend",route="authenticated",workspace="default"}} 2"#
        )));
    }
    let ingress_len = format!(
        "POST /auth HTTP/1.1\r\nHost: {proxy}\r\nConnection: close\r\nContent-Length: 5\r\napikey: alice-key\r\n\r\nhello"
    ).len();
    let egress_len = forwarded.headers.len() + "\r\n\r\n".len() + forwarded.body.len();
    for (direction, bytes) in [("ingress", ingress_len), ("egress", egress_len)] {
        assert!(body.contains(&format!(
            r#"kong_bandwidth_bytes{{service="backend",route="authenticated",direction="{direction}",workspace="default",consumer="alice"}} {bytes}"#
        )), "{body}");
    }

    assert_eq!(
        request(admin, "POST", "/config", "", "_format_version: '3.0'")
            .unwrap()
            .status,
        201
    );
    let unready = get(status, "/status/ready");
    assert_eq!(unready.status, 503);
    assert_eq!(
        unready.json(),
        json!({"message": "no configuration available (empty configuration present)"})
    );
    assert_eq!(
        get(status, "/status").json()["configuration_hash"],
        "00000000000000000000000000000000"
    );
    let disabled = get(status, "/metrics").body;
    assert!(disabled.contains(node_info));
    assert!(!disabled.contains("kong_http_requests_total"));
    assert_eq!(
        request(admin, "POST", "/config", "", &config)
            .unwrap()
            .status,
        201
    );
    let enabled = get(status, "/metrics").body;
    assert!(enabled.contains(upstream_latency));
    assert!(enabled.contains(node_info));
    drop(gateway);
}

#[test]
fn status_listens_on_any_address_and_shares_it_with_reuseport() {
    let start = |addr: &str| {
        Gateway::start(
            serve_command(BIN, &[Listen::Status])
                .args(["--config", "missing.yml", "--status-listen"])
                .arg(format!("{addr} reuseport backlog=16"))
                .env("RUST_LOG", "info"),
        )
    };
    let first = start("0.0.0.0:0");
    let port = first.addr("status").port();
    let second = start(&format!("0.0.0.0:{port}"));
    for gateway in [&first, &second] {
        assert_eq!(gateway.addr("status").port(), port);
        let logs = gateway.logs();
        assert!(
            logs.contains("starting without an active configuration"),
            "{logs}"
        );
        assert!(
            !logs.contains("status_listen") && !logs.contains('\x1b'),
            "{logs}"
        );
    }
    let status = SocketAddr::from(([127, 0, 0, 1], port));
    assert_eq!(
        request(status, "GET", "/status", "", "").unwrap().status,
        200
    );
}

fn admin_command(dir: &Path) -> Command {
    let mut command = serve_command(BIN, &[Listen::Admin]);
    command
        .current_dir(dir)
        .args(["--conf", "kong.conf", "--prefix", ".", "--threads", "1"]);
    command
}

#[test]
fn tokenless_admin_checks_write_origins_before_dispatch() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("kong.conf"),
        format!("database = off\nadmin_listen = {EPHEMERAL}\n"),
    )
    .unwrap();
    let gateway = Gateway::start(&mut admin_command(dir.path()));
    let addr = gateway.addr("admin");
    for (method, path) in [
        ("POST", "/services"),
        ("POST", "/config"),
        ("PATCH", "/acme"),
        ("PUT", "/upstreams/example/targets/example/healthy"),
        ("DELETE", "/cache"),
    ] {
        let reply = request_once(addr, method, path, "Origin: https://other.test\r\n", "").unwrap();
        assert_eq!(reply.status, 403, "{method} {path}");
    }
    // Forms from command-line tools carry no Origin. A foreign one is refused.
    let path = "/schemas/services/validate";
    let form = "Content-Type: application/x-www-form-urlencoded\r\n";
    for (origin, status) in [
        (String::new(), 200),
        (format!("Origin: http://{addr}\r\n"), 200),
        ("Origin: https://other.test\r\n".into(), 403),
    ] {
        let headers = format!("{form}{origin}");
        let reply = request_once(addr, "POST", path, &headers, "host=example.test").unwrap();
        assert_eq!(reply.status, status, "{origin}");
    }
}

#[test]
fn admin_access_precedes_handlers_and_audits_only_safe_metadata() {
    const VIEWER: &str = "3c5ccbfb28e0ca88d3fda43e60d2c9bba06719f75f968930a9bf9a609f33f269";
    const EDITOR: &str = "0e99feecd717126bbd2e29ad04b39a61cd876e659dada0e5ef929021131700e9";
    const BOOTSTRAP: &str = "fixture-bootstrap-token-longer-than-32";
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("tokens"),
        format!(" # comment\n\nconsole:rw:{EDITOR}:actor\n"),
    )
    .unwrap();
    fs::write(dir.path().join("kong.conf"), format!(
        "database = off\nadmin_listen = {EPHEMERAL}\nkyorux_admin_auth = on\n\
         kyorux_admin_auth_tokens = viewer:ro:{VIEWER}\nkyorux_admin_auth_tokens_file = tokens\n\
         admin_gui_url = https://gui.test/console\nkyorux_credential_encryption_key = unused-secret\n\
         request_debug_token = sample-debug-token\n\
         kyorux_credential_encryption_mode = hash\nkyorux_credential_encryption_legacy_lookup = off\n"
    )).unwrap();
    let mut gateway = Gateway::start(
        admin_command(dir.path())
            .env("KONG_KYORUX_ADMIN_AUTH_TOKEN", BOOTSTRAP)
            .env("KONG_LOG_LEVEL", "debug"),
    );
    let addr = gateway.addr("admin");
    let send = |method, path, headers| request_once(addr, method, path, headers, "").unwrap();
    let denied = send(
        "GET",
        "/key-auths/path-secret?token=query-secret",
        "Kong-Admin-Token: invalid-secret\r\nX-Kyorux-Actor: forged\r\n",
    );
    assert_eq!(denied.status, 401);
    assert_eq!(denied.json(), json!({"message":"Unauthorized"}));
    assert!(
        denied
            .headers
            .to_lowercase()
            .contains("www-authenticate: bearer realm=\"kong-admin\"")
    );
    assert!(
        denied
            .headers
            .to_lowercase()
            .contains("x-kong-admin-latency:")
    );
    let viewer = "Kong-Admin-Token: viewer-test\r\nX-Kyorux-Actor: forged\r\n";
    assert_eq!(send("HEAD", "/services", viewer).status, 200);
    assert_eq!(send("GET", "/config///", viewer).status, 403);
    assert_eq!(
        send("GET", "/proxy-cache/id/caches/path-secret", viewer).status,
        403
    );
    assert_eq!(
        send("POST", "/schemas/services/validate", viewer).status,
        403
    );
    assert_eq!(send("PATCH", "/acme", viewer).status, 403);
    assert_eq!(
        send(
            "OPTIONS",
            "/services",
            "Origin: https://gui.test\r\nAccess-Control-Request-Method: POST\r\n"
        )
        .status,
        204
    );
    let editor = "Authorization: Bearer editor-test\r\nX-Kyorux-Actor: alice+ui@example.test\r\n";
    let root = send("GET", "/", editor);
    assert_eq!(root.status, 200);
    let root_config = &root.json()["configuration"];
    assert_eq!(root_config["kyorux_admin_auth_tokens"], "******");
    assert!(root_config.get("kyorux_admin_auth_token").is_none());
    assert_eq!(root_config["kyorux_credential_encryption_key"], "******");
    assert_eq!(root_config["request_debug_token"], "******");
    assert_eq!(root_config["kyorux_credential_encryption_mode"], "hash");
    assert_eq!(
        root_config["kyorux_credential_encryption_legacy_lookup"],
        false
    );
    assert_eq!(
        request(
            addr,
            "POST",
            "/config",
            editor,
            "_format_version: '3.0'\n# private-body"
        )
        .unwrap()
        .status,
        201
    );
    assert_eq!(
        send(
            "DELETE",
            "/services/path-secret",
            &format!("Kong-Admin-Token: {BOOTSTRAP}\r\nX-Kyorux-Actor: forged\r\n")
        )
        .status,
        204
    );
    gateway.stop();
    let audit = fs::read_to_string(dir.path().join("logs/admin_audit.log")).unwrap();
    let records: Vec<Value> = audit
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(records.len(), 7, "{audit}");
    assert_eq!(records[0]["route"], "/key-auths/:keyauth_credentials");
    assert_eq!(records[0]["token"], "-");
    assert_eq!(records[0]["role"], "-");
    assert_eq!(records[3]["token"], "viewer");
    assert_eq!(records[3]["role"], "ro");
    assert_eq!(records[3]["route"], "/schemas/:db_entity_name/validate");
    assert_eq!(records[5]["status"], 201);
    assert_eq!(records[5]["token"], "console");
    assert_eq!(records[5]["actor"], "alice+ui@example.test");
    assert_eq!(records[6]["token"], "env");
    assert_eq!(records[6]["route"], "/services/:services");
    for r in &records {
        assert_eq!(r["event"], "kyorux.admin_audit");
        assert_eq!(r["client_ip"], "127.0.0.1");
        assert_eq!(r["ts"].as_str().unwrap().len(), 24);
        assert_eq!(r["request_id"].as_str().unwrap().len(), 32);
        assert!(r["node"].is_string());
    }
    let log = gateway.logs();
    assert!(log.contains("[kyorux] Admin API authentication failed"));
    assert!(!log.contains("alice+ui"));
    for secret in [
        VIEWER,
        EDITOR,
        BOOTSTRAP,
        "unused-secret",
        "sample-debug-token",
        "viewer-test",
        "editor-test",
        "invalid-secret",
        "path-secret",
        "query-secret",
        "private-body",
        "forged",
    ] {
        assert!(!audit.contains(secret) && !log.contains(secret) && !root.body.contains(secret));
    }
}

#[test]
fn read_only_admin_requires_write_access_for_raw_storage_routes() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("kong.conf"),
        format!("database = off\nadmin_listen = {EPHEMERAL}\n\
            kyorux_admin_auth = on\nkyorux_admin_audit_log = off\n\
            kyorux_admin_auth_tokens = viewer:ro:3c5ccbfb28e0ca88d3fda43e60d2c9bba06719f75f968930a9bf9a609f33f269,editor:rw:0e99feecd717126bbd2e29ad04b39a61cd876e659dada0e5ef929021131700e9\n"),
    ).unwrap();
    let gateway = Gateway::start(&mut admin_command(dir.path()));
    let addr = gateway.addr("admin");
    for path in [
        "/acme_storage",
        "/acme_storage/example%2Fkey///",
        "/sessions",
        "/sessions/00000000-0000-0000-0000-000000000001",
        "/cache/example",
        "/proxy-cache",
        "/proxy-cache/example",
        "/proxy-cache/plugin/caches/example",
    ] {
        for method in ["GET", "HEAD"] {
            let reply =
                request_once(addr, method, path, "Kong-Admin-Token: viewer-test\r\n", "").unwrap();
            assert_eq!(reply.status, 403, "{method} {path}");
        }
        let reply =
            request_once(addr, "GET", path, "Kong-Admin-Token: editor-test\r\n", "").unwrap();
        assert_ne!(reply.status, 403, "GET {path}");
    }
}

#[test]
fn exposure_and_audit_validation_run_at_startup() {
    let dir = tempfile::tempdir().unwrap();
    let conf = dir.path().join("kong.conf");
    fs::write(
        &conf,
        "database = off\nadmin_listen = 0.0.0.0:0\nkyorux_admin_exposure = error\n",
    )
    .unwrap();
    let check = kyorux_test_support::command(BIN)
        .args(["config", "check", "--conf"])
        .arg(&conf)
        .output()
        .unwrap();
    assert!(check.status.success());
    for (setting, diagnostic) in [
        ("", "Admin API exposed on 0.0.0.0:0 without authentication"),
        (
            "admin_listen = [::]:8001 ssl",
            "Admin API exposed on [0000:0000:0000:0000:0000:0000:0000:0000]:8001 without authentication",
        ),
        ("kyorux_admin_auth = on", "no tokens are configured"),
        ("kyorux_admin_auth = typo", "kyorux_admin_auth"),
        (
            "kyorux_admin_auth_token = short-secret",
            "at least 32 characters",
        ),
        (
            "kyorux_admin_auth_tokens_file = missing",
            "cannot read kyorux_admin_auth_tokens_file",
        ),
        (
            "kyorux_admin_auth_tokens = ui:rw:short-secret",
            "invalid hash",
        ),
        (
            "kyorux_admin_auth = on\nkyorux_admin_auth_token = fixture-bootstrap-token-longer-than-32\nkyorux_admin_audit_log = /dev/stdout",
            "requires nginx_daemon = off",
        ),
        (
            "kyorux_admin_auth = on\nkyorux_admin_auth_token = fixture-bootstrap-token-longer-than-32\nkyorux_admin_audit_log = missing/audit",
            "cannot open kyorux_admin_audit_log",
        ),
    ] {
        fs::write(&conf, format!("database = off\nadmin_listen = 0.0.0.0:0\nkyorux_admin_exposure = error\n{setting}\n")).unwrap();
        let result = admin_command(dir.path()).output().unwrap();
        assert!(!result.status.success());
        let err = String::from_utf8_lossy(&result.stderr);
        assert!(err.contains(diagnostic), "{err}");
        assert!(!err.contains("short-secret") && !err.contains("fixture-bootstrap"));
    }
}

#[test]
fn admin_exposure_warns_and_authenticated_reads_can_be_audited() {
    let dir = tempfile::tempdir().unwrap();
    let conf = dir.path().join("kong.conf");
    fs::write(&conf, "database = off\nadmin_listen = 0.0.0.0:8001\n").unwrap();
    // Stop startup after exposure validation without actually binding a public port.
    for (auth, expected) in [
        (
            "off",
            "Admin API exposed on 0.0.0.0:8001 without authentication; anyone who can reach it controls the gateway.",
        ),
        (
            "on",
            "Admin API on 0.0.0.0:8001 has no TLS; tokens travel in clear",
        ),
    ] {
        let output = admin_command(dir.path())
            .env("KONG_KYORUX_ADMIN_AUTH", auth)
            .env(
                "KONG_KYORUX_ADMIN_AUTH_TOKEN",
                "another-bootstrap-token-longer-than-32",
            )
            .env("KONG_KYORUX_ADMIN_AUDIT_LOG", "off")
            .args(["--headers", "invalid"])
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&output.stderr);
        assert!(
            err.contains(expected) && err.contains("headers: invalid entry"),
            "{err}"
        );
    }
    let mut gateway = Gateway::start(
        admin_command(dir.path())
            .args(["--admin-listen", EPHEMERAL])
            .env("KONG_KYORUX_ADMIN_AUTH", "on")
            .env(
                "KONG_KYORUX_ADMIN_AUTH_TOKEN",
                "another-bootstrap-token-longer-than-32",
            )
            .env("KONG_KYORUX_ADMIN_AUDIT_LOG", "/dev/stdout")
            .env("KONG_NGINX_DAEMON", "off")
            .env("KONG_LOG_LEVEL", "error")
            .env("KONG_KYORUX_ADMIN_AUDIT_READS", "on")
            .env("KONG_KYORUX_ADMIN_EXPOSURE", "error"),
    );
    let addr = gateway.addr("admin");
    let response = request_once(
        addr,
        "GET",
        "/status",
        "Kong-Admin-Token: another-bootstrap-token-longer-than-32\r\n",
        "",
    )
    .unwrap();
    assert_eq!(response.status, 200);
    gateway.stop();
    assert!(gateway.stderr().is_empty());
    let record: Value = serde_json::from_str(&gateway.stdout()).unwrap();
    assert_eq!(record["route"], "/status");
    assert_eq!(record["token"], "env");
    assert_eq!(record["status"], 200);
}
