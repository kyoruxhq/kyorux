use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use kyorux_test_support::{
    EPHEMERAL, Gateway, Listen, command, connect, listen_tcp, serve_command,
};

const TIMEOUT: Duration = Duration::from_secs(10);

fn serve_once(listener: TcpListener, response: &'static [u8]) -> Receiver<(String, Vec<u8>)> {
    let (send, receive) = mpsc::channel();
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream.set_read_timeout(Some(TIMEOUT)).unwrap();
        let mut reader = BufReader::new(&mut stream);
        let mut head = String::new();
        loop {
            let mut line = String::new();
            assert_ne!(reader.read_line(&mut line).unwrap(), 0);
            if line == "\r\n" {
                break;
            }
            head.push_str(&line);
        }
        let length = head
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
            .map_or(0, |(_, value)| value.trim().parse().unwrap());
        let mut body = vec![0; length];
        reader.read_exact(&mut body).unwrap();
        stream.write_all(response).unwrap();
        send.send((head, body)).unwrap();
    });
    receive
}

fn exchange(addr: SocketAddr, head: &str, body: &[u8]) -> String {
    let mut stream = connect(addr, TIMEOUT);
    stream.write_all(head.as_bytes()).unwrap();
    stream.write_all(body).unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    response
}

#[test]
fn native_key_auth_preserves_generated_identity_after_ingress_filtering() {
    let work = tempfile::tempdir().unwrap();
    let upstream = listen_tcp("127.0.0.1");
    let address = upstream.local_addr().unwrap();
    let file = work.path().join("kong.yml");
    std::fs::write(
        &file,
        format!(
            r#"
_format_version: "3.0"
services:
  - name: backend
    url: http://{address}
    routes: [{{paths: [/]}}]
    plugins:
      - name: key-auth
        config: {{anonymous: guest, hide_credentials: true}}
consumers:
  - username: member
    id: 11111111-1111-4111-8111-111111111111
    keyauth_credentials: [{{key: member-key, id: 22222222-2222-4222-8222-222222222222}}]
  - username: guest
    id: 33333333-3333-4333-8333-333333333333
"#
        ),
    )
    .unwrap();
    let gateway = Gateway::start(
        serve_command(env!("CARGO_BIN_EXE_kyorux"), &[Listen::Http])
            .arg("--config")
            .arg(&file)
            .args(["--listen", EPHEMERAL]),
    );

    for (key, id, username, credential, anonymous) in [
        (
            "apikey: member-key\r\n",
            "11111111-1111-4111-8111-111111111111",
            "member",
            Some("22222222-2222-4222-8222-222222222222"),
            None,
        ),
        (
            "",
            "33333333-3333-4333-8333-333333333333",
            "guest",
            None,
            Some("true"),
        ),
    ] {
        let requests = serve_once(
            upstream.try_clone().unwrap(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        let request = concat!(
            "GET / HTTP/1.1\r\n",
            "Host: example.test\r\n",
            "Connection: close, X-Consumer-Id, X-Consumer-Username\r\n",
            "Connection: X-Anonymous-Consumer, X-Credential-Identifier, X-Local\r\n",
            "X-Consumer-Id: client-only\r\n",
            "X-Consumer-Username: client-only\r\n",
            "X-Consumer-Custom-Id: client-only\r\n",
            "X-Credential-Identifier: client-only\r\n",
            "X-Anonymous-Consumer: client-only\r\n",
            "X-Local: client-only\r\n",
        );
        let response = exchange(gateway.addr("proxy"), &format!("{request}{key}\r\n"), b"");
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        let (head, _) = requests.recv_timeout(TIMEOUT).unwrap();
        assert!(!head.contains("client-only"), "{head}");
        for (name, value) in [
            ("x-consumer-id", Some(id)),
            ("x-consumer-username", Some(username)),
            ("x-credential-identifier", credential),
            ("x-anonymous-consumer", anonymous),
            ("apikey", None),
        ] {
            let actual: Vec<_> = head
                .lines()
                .filter_map(|line| line.split_once(':'))
                .filter_map(|(key, value)| key.eq_ignore_ascii_case(name).then_some(value.trim()))
                .collect();
            assert_eq!(actual, value.into_iter().collect::<Vec<_>>(), "{head}");
        }
    }
}

#[test]
fn delegates_the_full_request_and_never_falls_back_to_the_service() {
    let work = tempfile::tempdir().unwrap();
    let upstream = listen_tcp("127.0.0.1");
    let sidecar = listen_tcp("127.0.0.1");
    let (upstream_addr, sidecar_addr) = (
        upstream.local_addr().unwrap(),
        sidecar.local_addr().unwrap(),
    );
    let sidecar_requests = serve_once(
        sidecar,
        b"HTTP/1.1 202 From Lua\r\nContent-Length: 3\r\nConnection: close\r\nVia: lua\r\nX-Kong-Request-Id: lua-id\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n\r\nlua",
    );
    let upstream_requests = serve_once(
        upstream.try_clone().unwrap(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nnative",
    );
    let config = format!(
        r#"
_format_version: "3.0"
services:
  - name: backend
    url: http://{upstream_addr}/origin
    routes:
      - name: lua-route
        hosts: [client.example]
        paths: [/lua]
        plugins:
          - name: custom-lua
          - name: request-termination
            config: {{status_code: 418}}
      - name: native-route
        paths: [/native]
        plugins:
          - name: key-auth
          - name: acl
            config: {{allow: [staff], hide_groups_header: true}}
consumers:
  - username: member
    acls: [{{group: staff}}]
    keyauth_credentials: [{{key: member-key}}]
plugins:
  - name: prometheus
    config: {{status_code_metrics: true}}
"#
    );
    let file = work.path().join("kong.yml");
    std::fs::write(&file, &config).unwrap();

    let bin = env!("CARGO_BIN_EXE_kyorux");
    let check = command(bin)
        .args(["config", "check", "--file"])
        .arg(&file)
        .args(["--lua-sidecar", &sidecar_addr.to_string()])
        .output()
        .unwrap();
    assert!(check.status.success(), "{:?}", check);
    assert_eq!(
        String::from_utf8(check.stdout).unwrap(),
        "OK\nDelegated to Lua sidecar: lua-route\n"
    );

    let gateway = Gateway::start(
        serve_command(bin, &[Listen::Http, Listen::Admin, Listen::Status])
            .arg("--config")
            .env("RUST_LOG", "debug")
            .arg(&file)
            .args(["--lua-sidecar", &sidecar_addr.to_string()])
            .args(["--listen", EPHEMERAL])
            .args(["--admin-listen", EPHEMERAL])
            .args(["--status-listen", EPHEMERAL])
            .args(["--threads", "1", "--headers", "via,x-kong-request-id"]),
    );
    let [proxy, admin, status] = ["proxy", "admin", "status"].map(|kind| gateway.addr(kind));

    let body = b"\x00\xff\n";
    let response = exchange(
        proxy,
        concat!(
            "PATCH /lua/a%2fb?flag&value=%2b? HTTP/1.1\r\n",
            "Host: client.example:8088\r\n",
            "Connection: close, X-Hop\r\n",
            "X-Consumer-Id: client-only\r\n",
            "X_Consumer_Groups: client-only\r\n",
            "X-Consumer-New: client-only\r\n",
            "X-Credential-Identifier: client-only\r\n",
            "X-Anonymous_Consumer: client-only\r\n",
            "Proxy: client-only\r\n",
            "X-Hop: client-only\r\n",
            "Content-Length: 3\r\n",
            "X-Kept: first\r\n",
            "X-Kept: second\r\n",
            "X-Kong-Request-Id: incoming\r\n",
            "X-Forwarded-For: 192.0.2.1\r\n",
            "X-Forwarded-Proto: https\r\n",
            "X_Forwarded_Proto: https\r\n",
            "X-Forwarded-Host: spoof.example\r\n",
            "X-Forwarded-Port: 443\r\n",
            "X-Forwarded-Path: /spoof\r\n",
            "X-Forwarded-Path: /spoof-again\r\n",
            "X-Forwarded-Prefix: /spoof\r\n",
            "X-Real-IP: 192.0.2.2\r\n",
            "\r\n",
        ),
        body,
    );
    assert!(response.starts_with("HTTP/1.1 202 From Lua"), "{response}");
    let (_, response_body) = response.split_once("\r\n\r\n").unwrap();
    assert_eq!(response_body, "lua");
    for header in [
        "via: lua",
        "x-kong-request-id: lua-id",
        "set-cookie: a=1",
        "set-cookie: b=2",
    ] {
        assert!(
            response
                .lines()
                .any(|line| line.eq_ignore_ascii_case(header)),
            "{response}"
        );
    }
    let (head, received_body) = sidecar_requests.recv_timeout(TIMEOUT).unwrap();
    assert!(!head.contains("client-only"), "{head}");
    assert_eq!(received_body, body);
    assert!(
        head.starts_with("PATCH /lua/a%2fb?flag&value=%2b? HTTP/1.1\r\n"),
        "{head}"
    );
    for header in [
        "host: client.example:8088".to_owned(),
        "x-kept: first".into(),
        "x-kept: second".into(),
        "x-kong-request-id: incoming".into(),
        "x-forwarded-for: 192.0.2.1, 127.0.0.1".into(),
        "x-forwarded-proto: http".into(),
        "x-forwarded-host: client.example".into(),
        format!("x-forwarded-port: {}", proxy.port()),
        "x-forwarded-path: /lua/a%2fb".into(),
        "x-real-ip: 127.0.0.1".into(),
    ] {
        assert!(
            head.lines().any(|line| line.eq_ignore_ascii_case(&header)),
            "{head}"
        );
    }
    let lower_head = head.to_ascii_lowercase();
    assert!(!lower_head.contains("x-forwarded-prefix"));
    assert!(!lower_head.contains("x_forwarded_proto"));
    assert!(!lower_head.contains("/spoof"));

    let native_request = concat!(
        "GET /native/item HTTP/1.1\r\n",
        "Host: client.example\r\n",
        "apikey: member-key\r\n",
        "X-Consumer-Groups: supplied\r\n",
        "Connection: close, X-Hop\r\n",
        "X-Consumer-Id: client-only\r\n",
        "X_Consumer_Groups: client-only\r\n",
        "X-Consumer-New: client-only\r\n",
        "X-Credential-Identifier: client-only\r\n",
        "X-Anonymous_Consumer: client-only\r\n",
        "Proxy: client-only\r\n",
        "X-Hop: client-only\r\n",
        "\r\n",
    );
    let native_reply = exchange(proxy, native_request, b"");
    assert!(native_reply.ends_with("\r\n\r\nnative"), "{native_reply}");
    let (head, _) = upstream_requests.recv_timeout(TIMEOUT).unwrap();
    assert!(!head.contains("client-only"), "{head}");
    assert!(head.starts_with("GET /origin/item HTTP/1.1\r\n"), "{head}");

    // The Lua oracle preserves the client field when ACL hides groups.
    // Rust reserves it for the gateway even without a Connection nomination.
    let lower = head.to_ascii_lowercase();
    assert!(lower.contains("x-consumer-username: member"));
    assert!(!lower.contains("x-consumer-groups:"));
    assert!(!lower.contains("apikey:"));

    let metrics = exchange(
        status,
        "GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        b"",
    );
    let request_metrics: Vec<_> = metrics
        .lines()
        .filter(|line| line.starts_with("kong_http_requests_total{"))
        .collect();
    assert_eq!(request_metrics.len(), 1, "{metrics}");
    assert!(request_metrics[0].contains("route=\"native-route\""));

    let updated = format!("{config}  - name: custom-lua\n    route: native-route\n");
    let post = format!(
        "POST /config HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/yaml\r\nContent-Length: {}\r\n\r\n",
        updated.len(),
    );
    let reply = exchange(admin, &post, updated.as_bytes());
    assert!(reply.starts_with("HTTP/1.1 201"), "{reply}");
    let failure = exchange(
        proxy,
        &native_request.replace("/native/item", "/native/item?apikey=query-private"),
        b"",
    );
    assert!(failure.starts_with("HTTP/1.1 502"), "{failure}");
    assert!(
        failure.contains("An invalid response was received from the upstream server"),
        "{failure}"
    );
    // The node log writer can flush the error after the client receives the 502.
    let deadline = Instant::now() + TIMEOUT;
    let mut log = gateway.logs();
    while !log.contains("failed to proxy") && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
        log = gateway.logs();
    }
    assert!(log.contains("failed to proxy"));
    assert!(!log.contains("query-private"));
    assert!(!log.contains("member-key"));
    assert!(!failure.contains("query-private"));
    upstream.set_nonblocking(true).unwrap();
    assert_eq!(
        upstream.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}
