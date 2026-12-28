use std::fs;
use std::io::{Read, Write};
use std::net::Shutdown;
#[cfg(target_os = "linux")]
use std::net::SocketAddr;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
use kyorux_test_support::listen_udp;
use kyorux_test_support::{EPHEMERAL, Gateway, Listen, connect, listen_tcp, serve_command};
use serde_json::{Value, json};

const LIMIT: Duration = Duration::from_secs(8);

fn eventually<T>(mut check: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + LIMIT;
    loop {
        if let Some(value) = check() {
            return value;
        }
        assert!(Instant::now() < deadline, "condition timed out");
        thread::sleep(Duration::from_millis(10));
    }
}

fn start(dir: &Path, config: Value, listener: &str, flavor: &str, metrics: bool) -> Gateway {
    fs::write(dir.join("kong.json"), config.to_string()).unwrap();
    let listeners = if metrics {
        &[Listen::Stream, Listen::Status][..]
    } else {
        &[Listen::Stream][..]
    };
    let mut command = serve_command(env!("CARGO_BIN_EXE_kyorux"), listeners);
    command
        .current_dir(dir)
        .args([
            "--threads",
            "1",
            "--config",
            "kong.json",
            "--router-flavor",
            flavor,
        ])
        .env("KONG_STREAM_LISTEN", listener)
        .env("KONG_TRUSTED_IPS", "127.0.0.1");
    if metrics {
        command.args(["--status-listen", EPHEMERAL]);
    }
    Gateway::start(&mut command)
}

#[test]
fn proxy_protocol_and_half_close_feed_stream_logs_and_metrics() {
    let upstream = listen_tcp("127.0.0.1");
    let target = upstream.local_addr().unwrap();
    let backend = thread::spawn(move || {
        for _ in 0..2 {
            let (mut client, _) = upstream.accept().unwrap();
            client.set_read_timeout(Some(LIMIT)).unwrap();
            let mut request = Vec::new();
            client.read_to_end(&mut request).unwrap();
            assert_eq!(request, b"full request");
            client.write_all(b"reply after FIN").unwrap();
        }
    });
    let dir = tempfile::tempdir_in(".").unwrap();
    let logs = dir.path().canonicalize().unwrap().join("stream.log");
    let gateway = start(
        dir.path(),
        json!({
            "_format_version": "3.0",
            "services": [{
                "name": "backend", "protocol": "tcp", "host": target.ip().to_string(), "port": target.port(),
                "routes": [{
                    "name": "proxied", "protocols": ["tcp"], "sources": [{"ip": "203.0.113.1", "port": 54321}],
                    "plugins": [
                        {"name": "file-log", "protocols": ["tcp"], "config": {"path": logs}},
                        {"name": "prometheus", "protocols": ["tcp"], "config": {"status_code_metrics": true}}
                    ]
                }]
            }]
        }),
        "127.0.0.1:0 proxy_protocol reuseport",
        "traditional_compatible",
        true,
    );
    let address = gateway.addr("stream");
    let status = gateway.addr("status");
    let v1 = b"PROXY TCP4 203.0.113.1 127.0.0.1 54321 9000\r\n";
    let v2 = [
        b"\r\n\r\n\0\r\nQUIT\n".as_slice(),
        &[0x21, 0x11, 0, 12, 203, 0, 113, 1, 127, 0, 0, 1],
        &54321_u16.to_be_bytes(),
        &9000_u16.to_be_bytes(),
    ]
    .concat();
    for header in [v1.as_slice(), &v2] {
        let mut client = connect(address, LIMIT);
        client.write_all(header).unwrap();
        client.write_all(b"full request").unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).unwrap();
        assert_eq!(response, b"reply after FIN");
    }
    backend.join().unwrap();
    let lines = eventually(|| {
        let data = fs::read_to_string(&logs).ok()?;
        let lines: Vec<Value> = data
            .lines()
            .map(serde_json::from_str)
            .collect::<Result<_, _>>()
            .ok()?;
        (lines.len() == 2).then_some(lines)
    });
    for line in lines {
        assert_eq!(line["client_ip"], "203.0.113.1");
        assert_eq!(line["route"]["name"], "proxied");
        assert_eq!(line["service"]["name"], "backend");
        assert_eq!(line["session"]["status"], 200);
        assert_eq!(line["session"]["received"], 12);
        assert_eq!(line["session"]["sent"], 15);
        assert_eq!(line["tries"][0]["port"], target.port());
    }
    let mut client = connect(status, LIMIT);
    client
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut reply = String::new();
    client.read_to_string(&mut reply).unwrap();
    assert!(reply.contains("kong_stream_sessions_total{service=\"backend\",route=\"proxied\",code=\"200\",source=\"service\",workspace=\"default\"} 2"), "{reply}");
}

#[cfg(target_os = "linux")]
#[test]
fn wildcard_udp_uses_the_packet_destination_and_reuses_the_upstream_socket_until_idle() {
    let backend = listen_udp();
    backend.set_read_timeout(Some(LIMIT)).unwrap();
    let target = backend.local_addr().unwrap();
    let dir = tempfile::tempdir_in(".").unwrap();
    let logs = dir.path().canonicalize().unwrap().join("udp.log");
    let gateway = start(
        dir.path(),
        json!({
            "_format_version": "3.0",
            "services": [{
                "protocol": "udp", "host": target.ip().to_string(), "port": target.port(), "read_timeout": 1000,
                "routes": [{
                    "protocols": ["udp"],
                    "expression": "net.protocol == \"udp\" && net.dst.ip == 127.0.0.2",
                    "plugins": [{"name": "file-log", "protocols": ["udp"], "config": {"path": logs}}]
                }]
            }]
        }),
        "0.0.0.0:0 udp reuseport",
        "expressions",
        false,
    );
    let port = gateway.addr("stream").port();
    let client = listen_udp();
    client.set_read_timeout(Some(LIMIT)).unwrap();
    let addr: SocketAddr = format!("127.0.0.2:{port}").parse().unwrap();
    client.connect(addr).unwrap();
    let exchange = |payload: &[u8]| {
        client.send(payload).unwrap();
        let mut data = [0; 32];
        let (size, peer) = backend.recv_from(&mut data).unwrap();
        assert_eq!(&data[..size], payload);
        backend.send_to(&data[..size], peer).unwrap();
        let size = client.recv(&mut data).unwrap();
        assert_eq!(&data[..size], payload);
        peer
    };
    let socket = exchange(b"first");
    assert_eq!(exchange(b"second"), socket);
    let completed = eventually(|| {
        let log = fs::read_to_string(&logs).ok()?;
        serde_json::from_str::<Value>(log.lines().next()?).ok()
    });
    assert_eq!(completed["session"]["received"], 11);
    assert_eq!(completed["session"]["sent"], 11);
    // The allocator may reuse the old upstream port after the session closes.
    exchange(b"new session");
}
