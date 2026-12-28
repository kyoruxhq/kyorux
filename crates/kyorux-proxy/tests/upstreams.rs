use std::net::{SocketAddr, ToSocketAddrs};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::time::Duration;

use kyorux_pdk::DefaultsProfile;
use kyorux_proxy::{ConfigSource, Listener, ServeOptions, serve};
use kyorux_test_support::{EPHEMERAL, Gateway, listen_tcp_async};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpSocket, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

const LIMIT: Duration = Duration::from_secs(8);
const READY_CONFIG: &str = "_format_version: '3.0'\n";

#[test]
fn serve_fixture() {
    // Serve in a subprocess so the harness can cleanly stop Pingora.
    let Ok(config) = std::env::var("KYORUX_TEST_UPSTREAM_CONFIG") else {
        return;
    };
    let listener = || Listener {
        address: EPHEMERAL.into(),
        reuseport: true,
        ..Listener::default()
    };
    serve(ServeOptions {
        config: Some(ConfigSource::File(config.into())),
        proxy: vec![listener()],
        admin: vec![listener()],
        defaults: DefaultsProfile::Kyorux,
        threads: 2,
        upstream_request_id: true,
        ..ServeOptions::default()
    })
    .unwrap();
}

struct Backend {
    addr: SocketAddr,
    proxy_status: Arc<AtomicU16>,
    probe_status: Arc<AtomicU16>,
    probes: Arc<AtomicUsize>,
    worker: JoinHandle<()>,
}

impl Backend {
    fn start(label: &'static str, host: &str) -> Self {
        let listener = listen_tcp_async(host);
        let addr = listener.local_addr().unwrap();
        let proxy_status = Arc::new(AtomicU16::new(200));
        let probe_status = Arc::new(AtomicU16::new(200));
        let probes = Arc::new(AtomicUsize::new(0));
        let served_proxy_status = proxy_status.clone();
        let served_probe_status = probe_status.clone();
        let served_probes = probes.clone();
        let worker = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut reader = BufReader::new(&mut stream);
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap_or_default() == 0 {
                    continue;
                }
                let probe = line.split_ascii_whitespace().nth(1) == Some("/healthy");
                let mut host = String::new();
                let mut health_header = false;
                loop {
                    line.clear();
                    if reader.read_line(&mut line).await.unwrap_or_default() == 0 || line == "\r\n"
                    {
                        break;
                    }
                    if let Some((name, value)) = line.split_once(':') {
                        if name.eq_ignore_ascii_case("host") {
                            host = value.trim().to_owned();
                        } else if name.eq_ignore_ascii_case("x-probe") {
                            health_header = value.trim() == "check";
                        }
                    }
                }
                let status = if probe {
                    // A probe that misses the configured path or header cannot recover.
                    served_probes.fetch_add(1, Ordering::Relaxed);
                    if health_header && host == "probe.test" {
                        served_probe_status.load(Ordering::Relaxed)
                    } else {
                        500
                    }
                } else {
                    served_proxy_status.load(Ordering::Relaxed)
                };
                let body = format!("{label} {host}");
                let response = format!(
                    "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
            }
        });
        Self {
            addr,
            proxy_status,
            probe_status,
            probes,
            worker,
        }
    }
}

impl Drop for Backend {
    fn drop(&mut self) {
        self.worker.abort();
    }
}

async fn request(
    addr: SocketAddr,
    host: &str,
    method: &str,
    path: &str,
    body: &str,
) -> std::io::Result<(u16, String)> {
    timeout(LIMIT, async {
        let mut stream = TcpStream::connect(addr).await?;
        stream.write_all(
            format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes(),
        ).await?;
        let mut response = String::new();
        stream.read_to_string(&mut response).await?;
        let (head, body) = response.split_once("\r\n\r\n").expect("complete response");
        let status = head.split_ascii_whitespace().nth(1).unwrap().parse().unwrap();
        Ok((status, body.into()))
    })
    .await
    .expect("request timed out")
}

async fn get(addr: SocketAddr, path: &str) -> (u16, String) {
    request(addr, "client.test:8080", "GET", path, "")
        .await
        .unwrap()
}

async fn until_status(addr: SocketAddr, path: &str, status: u16) -> String {
    timeout(LIMIT, async {
        loop {
            if let Ok((actual, body)) = request(addr, "client.test:8080", "GET", path, "").await
                && actual == status
            {
                return body;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("never received HTTP {status} for {path}"))
}

#[tokio::test]
async fn gateway_balances_retries_and_checks_health_across_reload() {
    let a = Backend::start("a", "127.0.0.1");
    let b = Backend::start("b", "127.0.0.1");
    let local_ip = ("localhost", 0)
        .to_socket_addrs()
        .unwrap()
        .next()
        .unwrap()
        .ip();
    let local = Backend::start("dns", &local_ip.to_string());
    let health = Backend::start("health", "127.0.0.1");
    health.probe_status.store(500, Ordering::Relaxed);

    // Keep an address bound without listening so the retry always gets a refusal.
    let refused = TcpSocket::new_v4().unwrap();
    refused.bind(EPHEMERAL.parse().unwrap()).unwrap();
    let refused_addr = refused.local_addr().unwrap();

    let config = format!(
        r#"
_format_version: '3.0'
upstreams:
  - name: weighted.test
    host_header: backend.test
    targets:
      - {{target: '{a}', weight: 100}}
      - {{target: '{b}', weight: 300}}
  - name: retry.test
    targets:
      - {{target: '{refused_addr}', weight: 1000}}
      - {{target: 'localhost:{local_port}', weight: 100}}
  - name: health.test
    host_header: probe.test
    targets: [{{target: '{health}'}}]
    healthchecks:
      passive:
        unhealthy: {{http_failures: 2}}
      active:
        http_path: /healthy
        headers: {{X-Probe: [check]}}
        healthy: {{interval: 0.1, successes: 2}}
        unhealthy: {{interval: 0.1, http_failures: 2}}
services:
  - host: weighted.test
    routes:
      - paths: [/weighted]
      - paths: [/preserve]
        preserve_host: true
  - host: retry.test
    retries: 0
    connect_timeout: 250
    routes: [{{paths: [/no-retry]}}]
  - host: retry.test
    retries: 1
    connect_timeout: 250
    routes: [{{paths: [/retry]}}]
  - host: health.test
    retries: 0
    routes: [{{paths: [/health]}}]
"#,
        a = a.addr,
        b = b.addr,
        local_port = local.addr.port(),
        health = health.addr,
    );
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("kong.yml");
    std::fs::write(&path, config).unwrap();
    let gateway = Gateway::start(
        Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "serve_fixture", "--nocapture"])
            .env_remove("SSL_CERT_FILE")
            .env("KYORUX_TEST_UPSTREAM_CONFIG", path),
    );
    let proxy_addr = gateway.addr("proxy");
    let admin_addr = gateway.addr("admin");

    let a_expected = format!("a backend.test:{}", a.addr.port());
    let b_expected = format!("b backend.test:{}", b.addr.port());
    let mut counts = [0; 2];
    for _ in 0..8 {
        let (status, body) = get(proxy_addr, "/weighted/check").await;
        assert_eq!(status, 200);
        if body == a_expected {
            counts[0] += 1;
        } else {
            assert_eq!(body, b_expected);
            counts[1] += 1;
        }
    }
    assert_eq!(counts, [2, 6]);
    assert!(
        get(proxy_addr, "/preserve/check")
            .await
            .1
            .ends_with(" client.test:8080")
    );
    assert_eq!(get(proxy_addr, "/no-retry").await.0, 502);
    assert_eq!(
        get(proxy_addr, "/retry").await,
        (200, format!("dns localhost:{}", local.addr.port()))
    );

    let unavailable = until_status(proxy_addr, "/health", 503).await;
    assert!(unavailable.contains("failure to get a peer from the ring-balancer"));
    health.probe_status.store(200, Ordering::Relaxed);
    until_status(proxy_addr, "/health", 200).await;

    // Pause active successes while passive observations eject the peer.
    health.probe_status.store(418, Ordering::Relaxed);
    health.proxy_status.store(500, Ordering::Relaxed);
    assert_eq!(get(proxy_addr, "/health").await.0, 500);
    assert_eq!(get(proxy_addr, "/health").await.0, 500);
    assert_eq!(get(proxy_addr, "/health").await.0, 503);
    health.proxy_status.store(200, Ordering::Relaxed);
    assert_eq!(get(proxy_addr, "/health").await.0, 503);
    health.probe_status.store(200, Ordering::Relaxed);
    until_status(proxy_addr, "/health", 200).await;

    let (status, body) = request(
        admin_addr,
        &admin_addr.to_string(),
        "POST",
        "/config",
        READY_CONFIG,
    )
    .await
    .unwrap();
    assert_eq!(status, 201, "{body}");
    assert_eq!(get(proxy_addr, "/health").await.0, 404);
    sleep(Duration::from_millis(200)).await;
    let probes = health.probes.load(Ordering::Relaxed);
    assert!(probes >= 4);
    sleep(Duration::from_millis(350)).await;
    assert_eq!(health.probes.load(Ordering::Relaxed), probes);
}
